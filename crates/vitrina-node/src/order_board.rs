//! Источник очереди заказов Bufet One и антидребезг перехода в простой.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use vitrina_link::proto::{GuestBoardOrder, GuestBoardSnapshot, GuestBoardState};

/// Абстракция источника табло заказов (in-process для `bufet-hub` или сетевой клиент).
pub trait OrderBoardSource: Send + Sync {
    fn is_connected(&self) -> bool;
    fn snapshot(&self, point_id: i64) -> Option<GuestBoardSnapshot>;
}

/// Заглушка для автономного узла без подключения к Bufet One.
#[derive(Debug, Default)]
pub struct NullOrderBoardSource;

impl OrderBoardSource for NullOrderBoardSource {
    fn is_connected(&self) -> bool {
        false
    }

    fn snapshot(&self, _point_id: i64) -> Option<GuestBoardSnapshot> {
        None
    }
}

/// Потокобезопасное хранилище снимков табло в памяти (для встроенного режима `bufet-hub` и тестов).
#[derive(Debug, Default)]
pub struct InMemoryOrderBoardSource {
    connected: AtomicBool,
    boards: Mutex<HashMap<i64, GuestBoardSnapshot>>,
}

impl InMemoryOrderBoardSource {
    pub fn new(connected: bool) -> Self {
        Self {
            connected: AtomicBool::new(connected),
            boards: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::Relaxed);
    }

    pub fn set_snapshot(&self, snapshot: GuestBoardSnapshot) {
        self.boards.lock().unwrap().insert(snapshot.point_id, snapshot);
    }
}

impl OrderBoardSource for InMemoryOrderBoardSource {
    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    fn snapshot(&self, point_id: i64) -> Option<GuestBoardSnapshot> {
        self.boards.lock().unwrap().get(&point_id).cloned()
    }
}

/// Конечный автомат антидребезга простоя для одной точки Bufet One:
/// при появлении заказов мгновенно переходит в `Active`, а при обнулении очереди
/// держит `Active` в течение `idle_delay` перед возвратом в `Idle`.
#[derive(Debug)]
pub struct OrderBoardTracker {
    point_id: i64,
    idle_delay: Duration,
    revision: u64,
    state: GuestBoardState,
    became_empty_at: Option<Instant>,
    source_connected: bool,
    cooking: Vec<GuestBoardOrder>,
    ready: Vec<GuestBoardOrder>,
    updated_at: f64,
}

impl OrderBoardTracker {
    pub fn new(point_id: i64, idle_delay: Duration, apple_now: f64) -> Self {
        Self {
            point_id,
            idle_delay,
            revision: 0,
            state: GuestBoardState::Idle,
            became_empty_at: None,
            source_connected: false,
            cooking: Vec::new(),
            ready: Vec::new(),
            updated_at: apple_now,
        }
    }

    pub fn update_orders(
        &mut self,
        cooking: Vec<GuestBoardOrder>,
        ready: Vec<GuestBoardOrder>,
        source_connected: bool,
        now: Instant,
        apple_now: f64,
    ) -> bool {
        let has_orders = !cooking.is_empty() || !ready.is_empty();
        let next_state = if has_orders {
            self.became_empty_at = None;
            GuestBoardState::Active
        } else {
            match self.state {
                GuestBoardState::Active => {
                    let empty_since = *self.became_empty_at.get_or_insert(now);
                    if now.duration_since(empty_since) >= self.idle_delay {
                        self.became_empty_at = None;
                        GuestBoardState::Idle
                    } else {
                        GuestBoardState::Active
                    }
                }
                GuestBoardState::Idle => {
                    self.became_empty_at = None;
                    GuestBoardState::Idle
                }
            }
        };

        let changed = self.cooking != cooking
            || self.ready != ready
            || self.state != next_state
            || self.source_connected != source_connected;

        self.cooking = cooking;
        self.ready = ready;
        self.state = next_state;
        self.source_connected = source_connected;

        if changed {
            self.revision += 1;
            self.updated_at = apple_now;
        }
        changed
    }

    /// Проверяет таймер простоя: возвращает `true`, если состояние сменилось с `Active` на `Idle`.
    pub fn tick(&mut self, now: Instant, apple_now: f64) -> bool {
        if self.state != GuestBoardState::Active {
            return false;
        }
        let Some(empty_since) = self.became_empty_at else {
            return false;
        };
        if now.duration_since(empty_since) >= self.idle_delay {
            self.became_empty_at = None;
            self.state = GuestBoardState::Idle;
            self.revision += 1;
            self.updated_at = apple_now;
            return true;
        }
        false
    }

    pub fn snapshot(&self) -> GuestBoardSnapshot {
        GuestBoardSnapshot {
            point_id: self.point_id,
            revision: self.revision,
            updated_at: self.updated_at,
            state: self.state,
            source_connected: self.source_connected,
            cooking: self.cooking.clone(),
            ready: self.ready.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_activates_immediately_and_debounces_idle() {
        let t0 = Instant::now();
        let mut tracker = OrderBoardTracker::new(48679, Duration::from_secs(15), 100.0);
        assert_eq!(tracker.snapshot().state, GuestBoardState::Idle);

        // Появился заказ -> мгновенно Active.
        assert!(tracker.update_orders(
            vec![GuestBoardOrder { number: "101".into(), pickup_slot: None }],
            vec![],
            true,
            t0,
            101.0,
        ));
        assert_eq!(tracker.snapshot().state, GuestBoardState::Active);
        assert_eq!(tracker.snapshot().revision, 1);

        // Очередь опустела на t0 + 5с -> ещё Active до истечения 15с.
        let t1 = t0 + Duration::from_secs(5);
        assert!(tracker.update_orders(vec![], vec![], true, t1, 106.0));
        assert_eq!(tracker.snapshot().state, GuestBoardState::Active);

        // На t1 + 14с всё ещё Active.
        assert!(!tracker.tick(t1 + Duration::from_secs(14), 120.0));
        assert_eq!(tracker.snapshot().state, GuestBoardState::Active);

        // На t1 + 15с переходит в Idle.
        assert!(tracker.tick(t1 + Duration::from_secs(15), 121.0));
        assert_eq!(tracker.snapshot().state, GuestBoardState::Idle);
        assert_eq!(tracker.snapshot().revision, 3);
    }
}
