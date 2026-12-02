# vitrina-node

Self-hosted local network sync server for **Vitrina: Digital Signage**.

Run `vitrina-node` on a Mac, Linux PC, Raspberry Pi, Windows machine, or NAS inside your venue to store playlists and media locally and sync directly with Vitrina on iPhone, iPad, Apple TV, and Android over Wi-Fi — without cloud accounts or external servers.

## Features

- **Local-first storage:** Manifests, playlists, photos, and 4K videos live in a local directory on your hardware.
- **Zero cloud dependencies:** Advertises itself via Bonjour/mDNS (`_vitrina-node._tcp` on port `47820`).
- **End-to-end encrypted transport:** Generates a persistent self-signed TLS certificate (`ECDSA P-256`) and verifies clients via certificate SHA-256 fingerprint pinning and per-device Bearer tokens.
- **Role separation:** `panel` (iPhone/iPad/Android phone) can edit playlists and manage screens; `player` (Apple TV/Android TV) can only read playlists and report its own screen status.
- **Live sync:** Instant push over `WSS` (`/ws`) plus HTTP `Range` streaming and `SHA-256` integrity checks for large video files.

## Quick Start

### Option 1: Prebuilt binary (macOS, Linux, Windows)

1. Download the archive for your platform from [GitHub Releases](https://github.com/hiyolabs/vitrina-node/releases/latest) and verify its checksum against `SHA256SUMS.txt`.
2. Make the binary executable (macOS / Linux) and start it:

```sh
chmod +x vitrina-node
./vitrina-node --data ./vitrina-data --name "Main Café"
```

On startup, `vitrina-node` prints two values you will use in Vitrina:

- **Node fingerprint** (for example `1D7D-7EE3`)
- **6-digit pairing code** (rotates automatically after each paired device)

> Note for Linux/macOS headless servers without an interactive terminal: pairing works using the printed 6-digit code. When run interactively, `vitrina-node` also supports one-tap console approval from Apple TV (`[y/N]`).

### Option 2: Docker

```sh
docker compose up -d
docker compose logs -f
```

> On Linux hosts, use `network_mode: host` in `docker-compose.yml` so Bonjour/mDNS (`_vitrina-node._tcp`) is visible across your LAN. Without host networking, enter the host IP and port (`<host>:47820`) manually in Vitrina.

### Option 3: Build from source

Requires Rust `1.95+`:

```sh
cargo build --release --locked
./target/release/vitrina-node --data ./vitrina-data
```

## Pairing Devices

1. Open **Vitrina** on iPhone: **Settings → Storage → Local Node**.
2. Select your node from **Discovered Nodes** (or enter its `host:47820` address), enter the 6-digit pairing code shown in the node terminal, and tap **Connect**.
3. Open **Vitrina** on Apple TV: choose **Local Node**, select your node, and enter the next 6-digit code shown in the terminal.
4. Scan the TV QR code from your iPhone to link the screen.

## CLI Options

```text
vitrina-node [--port N] [--bind ADDR] [--data DIR] [--name NAME] [--no-bonjour]
vitrina-node peer ADDR CODE [panel|player]
```

- `--port N` — TCP/TLS port (default `47820`)
- `--bind ADDR` — listen address (default `0.0.0.0`)
- `--data DIR` — storage directory for TLS identity, config, manifests, and media (default `./node-data`)
- `--name NAME` — display name advertised via Bonjour and `/api/v1/health`
- `--no-bonjour` — disable mDNS advertisement
- `peer ADDR CODE [panel|player]` — diagnostic CLI client that pairs, checks `/api/v1/health` and `/api/v1/snapshot`, and streams `WSS` events

## Support

Setup guide: [hiyolabs.dev/vitrina/node/](https://hiyolabs.dev/vitrina/node/)  
Contact: [support@hiyolabs.dev](mailto:support@hiyolabs.dev)

## License

[MIT](LICENSE)
