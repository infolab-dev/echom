# AGENTS.md

Guidance for coding agents working in this repository. Docs, CLI help, errors, and code comments are English.

## What this is

echom is a self-hosted tunnel. `echom-server` terminates TLS on one port. `echom http PORT` publishes a local TCP port as HTTPS. Tunnel traffic is copied as bytes. It is not parsed and HTTP/2 is not offered. The base-domain apex is the admin panel.

## Invariants

- A tunnel request never waits on SQLite or PostgreSQL. The database is used when an agent connects or binds a name, and by the panel on the base-domain apex.
- The server never tells the agent which address to dial. The data preamble carries only a tunnel id the agent already created.
- Keep the Yamux driver alive after the opener is dropped. An outbound stream is announced on its first write, so open and the first write must run concurrently with accept.
- An exact grant wins over `*.zone`. A wildcard covers one label. The base-domain apex is never a tunnel. Reserved labels can be overridden only by an exact grant.
- Store agent tokens as SHA-256. The `ehm_` value is shown once. Panel sessions use `ehs_` and cannot bind a tunnel.
- SQLite is the default. `database_url` may be `postgres://` or `postgresql://`. SQL is written with `$1` placeholders and rewritten for SQLite. Flags and timestamps stay TEXT.
- Do not log or persist visitor request bodies.

## Layout

- `crates/echom-proto` — control frames, data preamble, Yamux and QUIC sessions
- `crates/echom-server` — listener, store, grants, router, admin CLI
- `crates/echom-cli` — `echom http`
- `web/` — React panel. `npm run build` writes `web/dist`, which the server embeds
- `docs/` — architecture and configuration

## Checks

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`ECHOM_TEST_POSTGRES` opts into the PostgreSQL store test. CI does not set it.

## Build order

Shipped: workspace, `echom/1`, HTTP and WebSocket splice, tokens, ephemeral names, file certificates, SQLite and PostgreSQL, CLI admin, the apex admin panel (first visitor creates the administrator; projects, domains, signup, and SMTP), ACME (DNS-01 for `*.` names, HTTP-01 for exact names on the base certificate, TLS-ALPN-01 for an exact custom name after the panel checks DNS), custom hostnames (an exact certificate requested from the panel, an optional `public_ips` check, and a one-label `*.zone` grant that rejects the neighboring user), the local inspector on `127.0.0.1:4040`, QUIC agent sessions with a TLS fallback, raw TCP tunnels (`tcp_ports`), HTTP basic auth checked on the agent, a visitor IP allow list checked before a stream is opened, one endpoint for a custom `*.zone` when that wildcard certificate is already loaded, several agents of one user on the same hostname, and a second server that shares the hostname map. The latency and idle-RSS figures are in `docs/measurements.md`.

The numbered build order is complete. A tunnel request still does not wait on the database. `admin_token` in an old config is ignored.
