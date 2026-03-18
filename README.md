# tg2l

`tg2l` is a local SOCKS5 proxy and relay for Telegram Desktop and generic TCP or UDP applications. It routes Telegram DC traffic through Telegram WebSocket endpoints and automatically falls back to direct TCP or a routed upstream SOCKS5 path when WebSocket transport is unavailable.

The project is written in Rust and supports macOS, Linux, and Windows.

## Compatibility Status

What was actually verified in this repository:

| Platform | Status | What was checked |
|---|---|---|
| macOS Apple Silicon | verified | `cargo test` passed on `aarch64-apple-darwin` |
| macOS Intel | source-compatible | `cargo check --target x86_64-apple-darwin` passed |
| Windows x64 MSVC | source-compatible | `cargo check --target x86_64-pc-windows-msvc` passed |
| Linux x64 GNU | supported, but not fully cross-checked from this macOS host | cross-check stopped in `openssl-sys` because macOS does not have a Linux OpenSSL sysroot configured |

Practical meaning:

- macOS is verified directly in this workspace.
- Windows code paths compile for the standard MSVC target.
- Linux is still a supported target, but from this macOS machine the limiting factor is cross-compiling OpenSSL for `native-tls`, not Rust source incompatibility.
- For Linux, the recommended validation path is a native Linux build using the package prerequisites listed below.

## What It Can And Cannot Do

- Telegram Desktop: supported directly through Telegram WebSocket endpoints.
- Other TCP and UDP applications: supported directly, through a routed upstream SOCKS5 proxy, or through a remote `tg2l relay` instance.
- Rule-based routing: supported for domain suffixes and IP CIDRs, with per-rule `direct` or `upstream` actions.
- UDP, QUIC, voice relays, and game traffic: supported for applications that use SOCKS5 `UDP ASSOCIATE`. If you configure an upstream SOCKS5 proxy, it must support UDP relay too.
- Applications that ignore SOCKS5 for UDP, WebRTC, or QUIC: still out of scope.

That means `tg2l` can act as a general local SOCKS5 front-end for blocked TCP and UDP applications, but it does not magically bypass DPI for arbitrary apps on its own. For non-Telegram traffic you usually still need an upstream proxy or relay outside the filtered network path, and UDP applications need to actually use SOCKS5.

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

The repository also includes extra ready-to-edit examples in the `examples/` folder:

| File | Use case |
|---|---|
| `examples/config.json` | Default sample used throughout this README |
| `examples/basic.json` | Minimal local-only setup with no upstream |
| `examples/upstream-all.json` | Send almost everything through an upstream proxy, but keep local networks direct |
| `examples/relay-client.json` | Local client config for your own remote `tg2l relay` server |
| `examples/discord.json` | Route Discord-related domains through upstream and leave the rest direct |
| `examples/youtube.json` | Route YouTube-related domains and media hosts through upstream |
| `examples/openai.json` | Route OpenAI and ChatGPT-related domains through upstream |
| `examples/steam.json` | Route common Steam domains through upstream |
| `examples/twitch.json` | Route Twitch streaming and asset domains through upstream |
| `examples/kick.json` | Route Kick web and streaming delivery domains through upstream |
| `examples/tiktok.json` | Route TikTok app, API, and common ByteDance delivery domains through upstream |
| `examples/instagram.json` | Route Instagram web and media delivery domains through upstream |
| `examples/netflix.json` | Route common Netflix app, media, and image domains through upstream |
| `examples/spotify.json` | Route Spotify app and CDN domains through upstream |
| `examples/claude.json` | Route Anthropic and Claude domains through upstream |
| `examples/whatsapp.json` | Route WhatsApp web and service domains through upstream |
| `examples/README.md` | Short guide explaining what each example does |

If you are not sure which file to start with:

- Start with `examples/basic.json` if you only need Telegram.
- Start with `examples/relay-client.json` if you want to use your own VPS.
- Start with `examples/discord.json`, `examples/youtube.json`, `examples/openai.json`, `examples/steam.json`, `examples/twitch.json`, `examples/kick.json`, `examples/tiktok.json`, `examples/instagram.json`, `examples/netflix.json`, `examples/spotify.json`, `examples/claude.json`, or `examples/whatsapp.json` if you want a ready-made service-specific starting point.
- Start with `examples/upstream-all.json` if you want a strict upstream-by-default setup.

3. Start the proxy:

```bash
cargo run -- run
```

If you want to chain routed traffic through an upstream SOCKS5 proxy:

```bash
cargo run -- run --upstream-socks5 proxy.example.com:1080
```

The same upstream is also used for SOCKS5 UDP relay traffic when the client issues `UDP ASSOCIATE`.

If you want to run your own remote upstream instead of depending on a third-party SOCKS5 server:

```bash
cargo run -- relay --host 0.0.0.0 --port 2080 --user alice --pass secret
```

If you want more logs while testing:

```bash
cargo run -- run -v
```

Keep that terminal open. The proxy works only while the `tg2l run` process is alive.

If you are using one of the example configs, the direct commands are:

```bash
cargo run -- run --config examples/basic.json
cargo run -- run --config examples/discord.json
cargo run -- run --config examples/youtube.json
cargo run -- run --config examples/openai.json
cargo run -- run --config examples/steam.json
cargo run -- run --config examples/twitch.json
cargo run -- run --config examples/kick.json
cargo run -- run --config examples/tiktok.json
cargo run -- run --config examples/instagram.json
cargo run -- run --config examples/netflix.json
cargo run -- run --config examples/spotify.json
cargo run -- run --config examples/claude.json
cargo run -- run --config examples/whatsapp.json
cargo run -- run --config examples/relay-client.json
```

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

Compatibility notes for macOS:

- Verified locally on Apple Silicon with `cargo test`.
- Also source-checked for Intel macOS with `cargo check --target x86_64-apple-darwin`.
- `open-in-telegram` uses the native `open` launcher.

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

Compatibility notes for Linux:

- The codebase is intended to work on Linux.
- Native Linux validation should use the package requirements above because `native-tls` depends on OpenSSL development files.
- A macOS-hosted cross-check for `x86_64-unknown-linux-gnu` was blocked by missing Linux OpenSSL sysroot configuration. That is a cross-build environment issue, not a Rust syntax issue in this repository.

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

Compatibility notes for Windows:

- Source-checked for `x86_64-pc-windows-msvc` with `cargo check`.
- The documented Windows toolchain assumption remains MSVC.
- `open-in-telegram` uses `cmd /C start`.

## Commands

### `run`

```bash
tg2l run [--config PATH] [--host 127.0.0.1] [--port 1080] [--dc-ip DC:IP ...] [--upstream-socks5 HOST:PORT] [--upstream-user USERNAME] [--upstream-pass PASSWORD] [-v]
```

Arguments:

| Argument | Default | Description |
|---|---|---|
| `--config` | platform-specific config path | Path to the JSON config file |
| `--host` | `127.0.0.1` | Local SOCKS5 listener address |
| `--port` | `1080` | Local SOCKS5 proxy port |
| `--dc-ip` | `2:149.154.167.220`, `4:149.154.167.220` | Target DC mapping; may be passed multiple times |
| `--upstream-socks5` | off | Forward non-Telegram TCP traffic, SOCKS5 UDP relay traffic, and Telegram TCP fallback through an upstream SOCKS5 proxy |
| `--upstream-user` | off | Optional username for the upstream SOCKS5 proxy |
| `--upstream-pass` | off | Optional password for the upstream SOCKS5 proxy |
| `-v`, `--verbose` | off | Enable debug logging |

Examples:

```bash
tg2l run
tg2l run --port 9050 --dc-ip 1:149.154.175.205 --dc-ip 2:149.154.167.220
tg2l run --upstream-socks5 proxy.example.com:1080
tg2l run --upstream-socks5 proxy.example.com:1080 --upstream-user alice --upstream-pass secret
tg2l run -v
```

### `relay`

```bash
tg2l relay [--host 127.0.0.1] [--port 2080] [--user USERNAME] [--pass PASSWORD]
```

Arguments:

| Argument | Default | Description |
|---|---|---|
| `--host` | `127.0.0.1` | Relay listener address |
| `--port` | `2080` | Relay listener port |
| `--user` | off | Optional username required by the relay |
| `--pass` | off | Optional password required by the relay |

Examples:

```bash
tg2l relay
tg2l relay --host 0.0.0.0 --port 2080
tg2l relay --host 0.0.0.0 --port 2080 --user alice --pass secret
```

Use this mode when you want to deploy `tg2l` on a remote VPS and then point `upstream_socks5` on the local proxy to that relay.

### `transparent`

```bash
tg2l transparent
```

This is a reserved entry point for future transparent interception work. In the current build it returns an explicit error because a real transparent mode still needs an OS-specific raw redirection engine such as TUN or tap, `pf` divert, or Linux `tproxy` with original-destination recovery.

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

If you prefer to begin from a prepared sample, copy one of the example files instead of editing from scratch.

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
  "verbose": false,
  "upstream_socks5": null,
  "default_route": "auto",
  "routing_rules": []
}
```

More ready-made configs are available in the `examples/` folder. That is the fastest way to start if you already know your deployment pattern.

Concrete service examples are included for Discord, YouTube, OpenAI, Steam, Twitch, Netflix, Spotify, Claude, and WhatsApp.

Example with rule-based routing through an upstream SOCKS5 proxy:

```json
{
  "host": "127.0.0.1",
  "port": 1080,
  "dc_ip": [
    "2:149.154.167.220",
    "4:149.154.167.220"
  ],
  "verbose": false,
  "upstream_socks5": {
    "host": "proxy.example.com",
    "port": 1080,
    "username": "alice",
    "password": "secret"
  },
  "default_route": "direct",
  "routing_rules": [
    {
      "name": "blocked-discord",
      "domains": ["*.discord.com", "discord.com"],
      "cidrs": [],
      "protocols": ["tcp", "udp"],
      "action": "upstream"
    },
    {
      "name": "local-network",
      "domains": [],
      "cidrs": ["10.0.0.0/8", "192.168.0.0/16", "127.0.0.0/8"],
      "protocols": ["tcp", "udp"],
      "action": "direct"
    }
  ]
}
```

Routing behavior:

- `default_route` may be `auto`, `direct`, or `upstream`.
- `auto` preserves current behavior: direct when no upstream is configured, upstream when it is configured.
- `routing_rules` are matched top to bottom, first match wins.
- `domains` accept exact hosts like `discord.com` and suffix patterns like `*.discord.com`.
- `cidrs` accept IPv4 or IPv6 CIDR blocks.
- `protocols` may include `tcp`, `udp`, or both.

Rule matching tips:

- Put narrow rules before broad rules.
- Use `default_route: "direct"` when only a few blocked apps should use upstream.
- Use `default_route: "upstream"` when most traffic should leave through upstream and only local networks should stay direct.
- Keep `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16` direct unless you have a very specific reason not to.

When `upstream_socks5` is enabled:

- Non-Telegram TCP connections may be routed through the upstream SOCKS5 proxy according to `default_route` and `routing_rules`.
- SOCKS5 `UDP ASSOCIATE` traffic may also be routed through the upstream SOCKS5 relay according to `default_route` and `routing_rules`.
- Telegram WebSocket mode still has priority when available.
- Telegram TCP fallback also follows the effective route decision for the destination IP.

When you want to avoid a third-party upstream, run `tg2l relay` on a remote host and point `upstream_socks5` to that relay instead.

Current limitations:

- UDP support is limited to SOCKS5 `UDP ASSOCIATE` with `FRAG=0`.
- If an application bypasses SOCKS5 for WebRTC, QUIC, or game UDP sockets, `tg2l` cannot intercept that traffic automatically.
- For blocked UDP paths you usually still need an upstream SOCKS5 server outside the filtered network path.
- `tg2l transparent` is only a scaffold right now; transparent interception itself is not implemented yet.

What this means for ordinary users:

- If an app already supports SOCKS5, `tg2l` can usually help.
- If an app opens its own raw UDP or WebRTC sockets outside SOCKS5, `tg2l` will not capture those packets automatically.
- If you want a simple, predictable setup, use one of the example configs and change only hostnames, ports, and credentials first.

CLI arguments passed to `run` override values from the JSON config file, but they do not rewrite the file on disk.

## Verification

```bash
cargo test
cargo build --release
```

The repository now includes integration tests that spin up a real `tg2l relay` instance and verify both `CONNECT` and `UDP ASSOCIATE` end to end.

Recommended verification by platform:

- macOS: `cargo test`
- Linux: `cargo test` on a native Linux machine after installing OpenSSL development packages
- Windows: `cargo build --release` or `cargo test` in a native MSVC environment

## License

[MIT License](LICENSE)