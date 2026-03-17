# tg2l

`tg2l` is a local SOCKS5 proxy for Telegram Desktop. It routes Telegram DC traffic through Telegram WebSocket endpoints and automatically falls back to direct TCP when WebSocket transport is unavailable.

The project is written in Rust and supports macOS, Linux, and Windows.

## How It Works

```text
Telegram Desktop -> SOCKS5 (127.0.0.1:1080) -> tg2l -> WSS (kws*.web.telegram.org) -> Telegram DC
```

1. The binary starts a local SOCKS5 proxy on `127.0.0.1:1080`.
2. It intercepts Telegram Desktop connections to Telegram IPv4 DC addresses.
3. It extracts the DC ID from the MTProto obfuscated init packet.
4. It opens a TLS WebSocket connection to `kws{N}.web.telegram.org`.
5. If the WebSocket transport fails or the endpoint returns a redirect, it falls back to direct TCP.

## Quick Start

Use this flow if you want `tg2l` to work with Telegram Desktop with the least amount of guesswork.

1. Build the binary:

```bash
cargo build --release
```

Release binary paths:

- macOS and Linux: `target/release/tg2l`
- Windows: `target\release\tg2l.exe`

2. Choose how you want to provide the config:

- Simplest option: do nothing. `tg2l run` creates the default config automatically if it does not exist.
- If you want to create and edit the default config file explicitly:

```bash
cargo run -- init-config
```

- If you want to use the committed sample config from this repository directly:

```bash
cargo run -- run --config examples/config.json
```

The sample file is stored at `examples/config.json`.

3. Start the proxy:

```bash
cargo run -- run
```

If you want more logs while testing:

```bash
cargo run -- run -v
```

Keep that terminal open. The proxy works only while the `tg2l run` process is alive.

4. Verify that the local SOCKS5 listener is up.

macOS and Linux:

```bash
lsof -nP -iTCP:1080 -sTCP:LISTEN
```

Windows PowerShell:

```powershell
Get-NetTCPConnection -LocalPort 1080 -State Listen
```

If you changed the port, replace `1080` with your custom value.

5. Configure Telegram Desktop to use the proxy.

Open Telegram Desktop settings and go to `Settings` -> `Advanced` -> `Connection type` -> `Use custom proxy`.

Use these values:

| Field | Value |
|---|---|
| Type | `SOCKS5` |
| Server | `127.0.0.1` |
| Port | `1080` |
| Username | empty |
| Password | empty |

Optional shortcut: open Telegram Desktop with a ready-to-use `tg://` SOCKS5 link:

```bash
cargo run -- open-in-telegram
```

Print the `tg://` URL without launching Telegram:

```bash
cargo run -- open-in-telegram --print-only
```

`tg2l open-in-telegram` is only a convenience shortcut. It does not replace the need to keep the proxy process running.

6. Save the Telegram proxy settings and make sure Telegram shows the proxy as connected.

7. Confirm that everything works.

- Send a message.
- Refresh chats.
- Download a file or media.

8. To stop the proxy, return to the terminal where `tg2l run` is active and press `Ctrl+C`.

## Build Instructions by Platform

### macOS

Requirements:

- Rust toolchain installed via `rustup`

Build:

```bash
cargo build --release
```

Run:

```bash
./target/release/tg2l run
```

Then go back to the `Quick Start` section and continue from step 4.

Optional shortcut to open Telegram proxy settings:

```bash
./target/release/tg2l open-in-telegram
```

### Linux

Requirements:

- Rust toolchain installed via `rustup`
- OpenSSL development files
- `pkg-config`
- `xdg-open` if you want `open-in-telegram` to launch Telegram automatically

Example packages:

Debian or Ubuntu:

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libssl-dev xdg-utils
```

Fedora:

```bash
sudo dnf install -y gcc pkg-config openssl-devel xdg-utils
```

Build:

```bash
cargo build --release
```

Run:

```bash
./target/release/tg2l run
```

Then go back to the `Quick Start` section and continue from step 4.

Optional shortcut to open Telegram proxy settings:

```bash
./target/release/tg2l open-in-telegram
```

### Windows

Requirements:

- Rust toolchain installed via `rustup`
- Visual Studio Build Tools with the MSVC C++ toolchain

Build in PowerShell:

```powershell
cargo build --release
```

Run:

```powershell
.\target\release\tg2l.exe run
```

Then go back to the `Quick Start` section and continue from step 4.

Optional shortcut to open Telegram proxy settings:

```powershell
.\target\release\tg2l.exe open-in-telegram
```

## Commands

### `run`

```bash
tg2l run [--config PATH] [--host 127.0.0.1] [--port 1080] [--dc-ip DC:IP ...] [-v]
```

Arguments:

| Argument | Default | Description |
|---|---|---|
| `--config` | platform-specific config path | Path to the JSON config file |
| `--host` | `127.0.0.1` | Local SOCKS5 listener address |
| `--port` | `1080` | Local SOCKS5 proxy port |
| `--dc-ip` | `2:149.154.167.220`, `4:149.154.167.220` | Target DC mapping; may be passed multiple times |
| `-v`, `--verbose` | off | Enable debug logging |

Examples:

```bash
tg2l run
tg2l run --port 9050 --dc-ip 1:149.154.175.205 --dc-ip 2:149.154.167.220
tg2l run -v
```

### `open-in-telegram`

```bash
tg2l open-in-telegram [--config PATH] [--print-only]
```

Platform launchers used by this command:

- macOS: `open`
- Linux: `xdg-open`
- Windows: `cmd /C start`

Use `--print-only` if you only need the URL.

### `init-config`

```bash
tg2l init-config [--config PATH] [--force]
```

## Telegram Desktop Setup

The complete end-to-end setup is already described in the `Quick Start` section.
Use this section only as a reference for the Telegram-side settings.

### Automatic

Optional convenience shortcut:

```bash
tg2l open-in-telegram
```

### Manual

1. Open Telegram Desktop settings.
2. Go to `Advanced` -> `Connection type` -> `Use custom proxy`.
3. Add a SOCKS5 proxy with these values:

| Field | Value |
|---|---|
| Type | `SOCKS5` |
| Server | `127.0.0.1` |
| Port | `1080` |
| Username | empty |
| Password | empty |

## Configuration

Configuration is optional. If the config file passed to `run` does not exist, `tg2l` creates it with default values automatically.

You can use the committed sample config directly:

```bash
tg2l run --config examples/config.json
```

Or create the default config file explicitly:

```bash
tg2l init-config
```

Default config path by platform:

- macOS: `~/Library/Application Support/tg2l/config.json`
- Linux: `~/.config/tg2l/config.json`
- Windows: `%AppData%\tg2l\config.json`

If you want to copy the committed sample config into the default location:

macOS:

```bash
mkdir -p ~/Library/Application\ Support/tg2l
cp examples/config.json ~/Library/Application\ Support/tg2l/config.json
```

Linux:

```bash
mkdir -p ~/.config/tg2l
cp examples/config.json ~/.config/tg2l/config.json
```

Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force "$env:AppData\tg2l" | Out-Null
Copy-Item .\examples\config.json "$env:AppData\tg2l\config.json" -Force
```

Example config:

Committed sample file: `examples/config.json`

```json
{
  "host": "127.0.0.1",
  "port": 1080,
  "dc_ip": [
    "2:149.154.167.220",
    "4:149.154.167.220"
  ],
  "verbose": false
}
```

CLI arguments passed to `run` override values from the JSON config file, but they do not rewrite the file on disk.

## Verification

```bash
cargo test
cargo build --release
```

## License

[MIT License](LICENSE)