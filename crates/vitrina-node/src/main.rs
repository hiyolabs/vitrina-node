//! `vitrina-node [--port N] [--bind ADDR] [--data DIR] [--name NAME] [--no-bonjour]`
//! Запускает локальный узел Vitrina до остановки (Ctrl+C).
//! `vitrina-node peer ADDR CODE [panel|player]` — диагностический клиент: сопрягается,
//! проверяет `/api/v1/health` и `/api/v1/snapshot`, слушает WSS-события 60 с.

use std::io::IsTerminal;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use vitrina_link::client;
use vitrina_link::proto::{ClientRole, GuestBoardSnapshot, ManifestKind};
use vitrina_node::cert::Identity;
use vitrina_node::config::NodeConfig;
use vitrina_node::order_board::NullOrderBoardSource;
use vitrina_node::server::{Approval, Node};
use vitrina_node::store::DirStore;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("peer") {
        return peer(&args[1..]);
    }
    let mut port_override: Option<u16> = None;
    let mut bind_override: Option<String> = None;
    let mut data = std::path::PathBuf::from("node-data");
    let mut bonjour = true;
    let mut name_override: Option<String> = None;

    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--no-bonjour" {
            bonjour = false;
            continue;
        }
        match (a.as_str(), it.next()) {
            ("--port", Some(v)) => {
                port_override = Some(v.parse().unwrap_or_else(|_| fail("--port: число 1–65535")))
            }
            ("--bind", Some(v)) => bind_override = Some(v),
            ("--data", Some(v)) => data = v.into(),
            ("--name", Some(v)) => name_override = Some(v),
            _ => fail(
                "использование: vitrina-node [--port N] [--bind ADDR] [--data DIR] [--name NAME] [--no-bonjour] | vitrina-node peer ADDR CODE [panel|player]",
            ),
        }
    }

    if std::fs::create_dir_all(&data).is_err() {
        fail("не удалось создать каталог данных");
    }
    let mut cfg = NodeConfig::load_or_default(&data);
    if let Some(p) = port_override {
        cfg.port = p;
    }
    if let Some(b) = bind_override {
        cfg.bind = b;
    }
    if let Some(n) = name_override {
        cfg.node_name = n;
    }
    if !data.join("config.json").exists() {
        let _ = cfg.save(&data);
    }

    let id = Identity::load_or_create(&data).unwrap_or_else(|e| fail(&e));
    let tls = id.server_config().unwrap_or_else(|e| fail(&e));
    let listener = std::net::TcpListener::bind((cfg.bind.as_str(), cfg.port))
        .unwrap_or_else(|_| fail("порт занят или адрес недоступен"));
    let approval = console_approval();
    let interactive = approval.is_some();
    let cfg_log = cfg.clone();

    let node = Node::new(
        Box::new(DirStore(data.clone())),
        cfg,
        id.fingerprint.clone(),
        Arc::new(NullOrderBoardSource),
        Box::new(|code| println!("Код сопряжения: {code}")),
        approval,
    );

    println!(
        "Узел «{}» слушает {}:{}, данные в {}",
        cfg_log.node_name,
        cfg_log.bind,
        cfg_log.port,
        data.display()
    );
    println!(
        "Отпечаток узла: {} (сверьте на экране при сопряжении)",
        vitrina_link::short_fingerprint(&id.fingerprint)
    );
    let loopback = cfg_log
        .bind
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    let _bonjour = if bonjour && !loopback {
        announce(cfg_log.port, &id.fingerprint, interactive, &cfg_log, false)
    } else {
        None
    };
    node.serve(listener, tls);
}

struct ConsoleRequest {
    name: String,
    role: ClientRole,
    tag: String,
    reply: mpsc::Sender<bool>,
}

fn console_approval() -> Option<Approval> {
    if !std::io::stdin().is_terminal() {
        return None;
    }
    let (tx, rx) = mpsc::sync_channel::<ConsoleRequest>(0);
    std::thread::Builder::new()
        .name("node-console".into())
        .spawn(move || {
            for request in rx {
                println!(
                    "Подключить «{}» ({})? Сверьте метку {} на устройстве. Введите да и нажмите Enter (пустой Enter — отказ).",
                    request.name,
                    request.role.as_str(),
                    request.tag
                );
                let mut answer = String::new();
                if !matches!(std::io::stdin().read_line(&mut answer), Ok(n) if n > 0) {
                    break;
                }
                let allowed = matches!(answer.trim().to_lowercase().as_str(), "да" | "yes");
                let _ = request.reply.send(allowed);
            }
        })
        .ok()?;
    Some(Box::new(move |name, role, tag| {
        let (reply, result) = mpsc::channel();
        let clean_name: String = name
            .chars()
            .map(|c| if c.is_alphanumeric() || " -_".contains(c) { c } else { ' ' })
            .collect();
        tx.try_send(ConsoleRequest {
            name: clean_name,
            role,
            tag: tag.to_owned(),
            reply,
        })
        .map_err(|_| "Завершите предыдущий запрос в терминале узла и повторите снова.".to_string())?;
        match result.recv_timeout(Duration::from_secs(60)) {
            Ok(true) => Ok(()),
            Ok(false) => Err("Узел отклонил подключение.".into()),
            Err(_) => {
                println!("Запрос {tag} закрыт. Нажмите Enter для следующего запроса.");
                Err("Время подтверждения истекло.".into())
            }
        }
    }))
}

fn announce(
    port: u16,
    fingerprint: &str,
    interactive: bool,
    cfg: &NodeConfig,
    bufet_active: bool,
) -> Option<mdns_sd::ServiceDaemon> {
    let short = vitrina_link::short_fingerprint(fingerprint);
    let daemon = mdns_sd::ServiceDaemon::new()
        .map_err(|e| eprintln!("Bonjour недоступен: {e}"))
        .ok()?;
    let host = format!("vitrina-node-{}.local.", &fingerprint[..8]);
    let port_text = port.to_string();
    let ver = env!("CARGO_PKG_VERSION");
    let v_text = vitrina_link::PROTOCOL_VERSION.to_string();
    let approval_mode = if interactive { "console" } else { "code" };
    let bufet_flag = if bufet_active { "1" } else { "0" };
    let properties = [
        ("fp", fingerprint),
        ("host", host.trim_end_matches('.')),
        ("port", port_text.as_str()),
        ("v", v_text.as_str()),
        ("name", cfg.node_name.as_str()),
        ("ver", ver),
        ("approval", approval_mode),
        ("bufet", bufet_flag),
    ];
    let info = mdns_sd::ServiceInfo::new(
        &format!("{}.local.", vitrina_link::SERVICE),
        &format!("{} {short}", cfg.node_name),
        &host,
        "",
        port,
        &properties[..],
    )
    .map(mdns_sd::ServiceInfo::enable_addr_auto)
    .map_err(|e| eprintln!("Bonjour: {e}"))
    .ok()?;
    daemon
        .register(info)
        .map_err(|e| eprintln!("Bonjour: {e}"))
        .ok()?;
    println!("Объявлен в сети как «{} {short}» ({})", cfg.node_name, vitrina_link::SERVICE);
    Some(daemon)
}

struct Print(Instant);

impl client::WsSink for Print {
    fn connected(&self, on: bool, revision: u64, node_name: &str, bufet_connected: bool) {
        println!(
            "{:>6} мс  связь={on} rev={revision} узел=«{node_name}» bufet={bufet_connected}",
            self.0.elapsed().as_millis()
        );
    }

    fn manifest_changed(&self, kind: ManifestKind, id: &str, revision: u64, deleted: bool) {
        println!(
            "{:>6} мс  manifest {} {} rev={revision} deleted={deleted}",
            self.0.elapsed().as_millis(),
            kind.as_str(),
            id
        );
    }

    fn status_changed(&self, screen_id: &str, revision: u64) {
        println!(
            "{:>6} мс  status {} rev={revision}",
            self.0.elapsed().as_millis(),
            screen_id
        );
    }

    fn order_board_changed(&self, snapshot: GuestBoardSnapshot) {
        println!(
            "{:>6} мс  board point={} state={:?} cooking={} ready={}",
            self.0.elapsed().as_millis(),
            snapshot.point_id,
            snapshot.state,
            snapshot.cooking.len(),
            snapshot.ready.len()
        );
    }

    fn refused(&self, message: &str) {
        println!("отказ: {message}");
    }
}

fn peer(args: &[String]) {
    let [addr, code, rest @ ..] = args else {
        fail("vitrina-node peer ADDR CODE [panel|player]")
    };
    let role = match rest.first().map(String::as_str) {
        None | Some("panel") => ClientRole::Panel,
        Some("player") => ClientRole::Player,
        _ => fail("роль должна быть panel или player"),
    };
    let addr = client::normalize(addr).unwrap_or_else(|| fail("некорректный адрес"));
    let device = format!("peer-{}", std::process::id());
    let paired = client::pair(&addr, code, &device, "Проверка с Mac", role, None)
        .unwrap_or_else(|e| fail(&e.message()));
    println!(
        "сопряжено ({}), отпечаток узла {}",
        paired.role.as_str(),
        vitrina_link::short_fingerprint(&paired.fingerprint)
    );
    let http = client::HttpClient::new(&addr, &device, &paired.token, &paired.fingerprint);
    match http.health() {
        Ok(h) => println!("health: {h}"),
        Err(e) => fail(&e.message()),
    }
    match http.snapshot() {
        Ok((s, etag)) => println!("snapshot etag={etag}: {s}"),
        Err(e) => fail(&e.message()),
    }
    let _link = client::WsLink::start(
        &addr,
        &device,
        &paired.token,
        &paired.fingerprint,
        vec![],
        Arc::new(Print(Instant::now())),
    );
    std::thread::sleep(Duration::from_secs(60));
}

fn fail(message: &str) -> ! {
    eprintln!("vitrina-node: {message}");
    std::process::exit(2)
}
