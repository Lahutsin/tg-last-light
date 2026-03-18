# Examples

This folder contains ready-to-edit sample configs for common setups.

- `config.json`: default sample used by the main README.
- `basic.json`: minimal local-only setup with no upstream.
- `upstream-all.json`: send almost everything through the upstream SOCKS5 proxy, but keep local networks direct.
- `relay-client.json`: local client config for a remote `tg2l relay` running on your own VPS.
- `discord.json`: route Discord-related domains through upstream and keep most other traffic direct.
- `youtube.json`: route YouTube-related domains and media hosts through upstream.
- `openai.json`: route OpenAI and ChatGPT-related domains through upstream.
- `steam.json`: route common Steam storefront, community, chat, and content domains through upstream.
- `twitch.json`: route Twitch streaming and asset domains through upstream.
- `kick.json`: route Kick web and streaming delivery domains through upstream.
- `tiktok.json`: route TikTok app, API, and common ByteDance delivery domains through upstream.
- `instagram.json`: route Instagram web and media delivery domains through upstream.
- `netflix.json`: route common Netflix app, media, and image domains through upstream.
- `spotify.json`: route Spotify app and CDN domains through upstream.
- `claude.json`: route Anthropic and Claude domains through upstream.
- `whatsapp.json`: route WhatsApp web and service domains through upstream.

Service-specific examples are starting points, not exhaustive vendor maps. Large services often use extra CDN hosts, regional edges, or game-specific backends. If one example is close but not complete for your case, extend the domain list instead of starting from scratch.

Typical flows:

1. Open one of these files.
2. Replace `proxy.example.com` or `your-vps.example.com` with a real host.
3. Replace credentials if you use authenticated upstream access.
4. Run:

```bash
cargo run -- run --config examples/<file>.json
```

Examples:

```bash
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
```

For a remote self-hosted relay, start the server on the VPS with:

```bash
tg2l relay --host 0.0.0.0 --port 2080 --user alice --pass secret
```