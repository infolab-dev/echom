# echom

echom exposes a local HTTP port on a public HTTPS URL. You run the server on a VPS. A developer runs `echom http PORT` and gets a URL on your domain.

This repository is the tunnel, both databases, the admin panel, and ACME issuance. The agent session is QUIC, with TLS as the fallback. `echom tcp` publishes a raw TCP port when the server has `tcp_ports` set.

## What you get

- One process, `echom-server`, terminates TLS and splices each public connection to the agent.
- One client, `echom`, dials the server and forwards a local TCP port.
- SQLite by default. Set `database_url` to PostgreSQL when you install the server.
- Hostnames are granted per user: an exact name, a one-label wildcard such as `*.example.com`, or a random label under the base domain.
- `https://{base_domain}/` is the panel. The first visitor creates the administrator. After that, people sign in and manage users, projects, domains, and agent tokens.
- `echom http` serves a request inspector at `http://127.0.0.1:4040`. Captured requests stay on the developer machine.

Public traffic is HTTP/1.1, including WebSocket and SSE. The server does not parse the request. It copies bytes after the TLS handshake, so the local server speaks HTTP/1.1 to its usual clients. The agent tries QUIC first and falls back to TLS. `--transport tcp` or `--transport quic` selects one.

## Install

Developers need the `echom` client. A GitHub Release or Homebrew is enough. Building from source is for development.

### GitHub Release

Download the archive for this machine from [Releases](https://github.com/infolab-dev/echom/releases). The archive contains the `echom` client.

```sh
tar -xzf echom-0.1.1-aarch64-apple-darwin.tar.gz
install -m 755 echom-0.1.1-aarch64-apple-darwin/echom "$HOME/.local/bin/echom"
```

Use `x86_64-apple-darwin` on an Intel Mac, and the matching Linux archive on Linux. `$HOME/.local/bin` must be on `PATH`.

### Homebrew

```sh
brew install infolab-dev/echom/echom
```

That installs the client from the tap [infolab-dev/homebrew-echom](https://github.com/infolab-dev/homebrew-echom).

### From source

Rust stable is enough. The workspace builds two binaries:

```sh
cargo build --release
```

`target/release/echom-server` stays on the VPS. `target/release/echom` is what developers run.

## Releasing

A push to `main` publishes a release when `Cargo.toml` has a version that is not tagged yet. Bump the workspace version, for example from `0.1.1` to `0.1.2`, and push. The workflow builds only the `echom` client, creates the tag `v0.1.2`, and attaches archives for Apple silicon, Intel Mac, Linux x86_64, and Linux arm64, plus `SHA256SUMS`. The four targets build in parallel. A push that leaves the version unchanged does not publish again. After a new release, update the version and checksums in the Homebrew tap.

## Quick start

Use a name you can point at the machine, or `echom.test` with a hosts entry while you try it locally.

```sh
cargo build --release
./target/release/echom-server cert --domain echom.test --out certs
```

That writes `certs/ca.pem`, `certs/cert.pem`, and `certs/key.pem`. The leaf covers `echom.test` and `*.echom.test`. Copy [`examples/server.toml`](examples/server.toml) next to those paths and edit `base_domain` if you changed it.

```sh
./target/release/echom-server user --config examples/server.toml add alice
./target/release/echom-server token --config examples/server.toml create --user alice --name laptop
./target/release/echom-server serve --config examples/server.toml
```

The token is printed once and starts with `ehm_`. Only its SHA-256 hash is stored.

On the developer machine, trust `ca.pem` and save [`examples/client.toml`](examples/client.toml) as `~/.config/echom/config.toml`. Then:

```sh
echom http 3000
```

With no `--domain`, the server mints one label under the base domain, for example `https://k7h2mq9c.echom.test:8443`. The same process prints an inspector URL, `http://127.0.0.1:4040` unless you pass `--inspect` or `--no-inspect`. The page lists requests that passed through this agent. The server still only copies bytes and does not store them. To hold a stable name, grant it first:

```sh
./target/release/echom-server grant --config examples/server.toml add --user alice --domain app.echom.test
echom http 3000 --domain app.echom.test
```

Point DNS at the VPS before anyone else can open the URL. An `A` (or `AAAA`) record for the base domain and for `*.base` covers ephemeral names and names under that zone. A granted name on another zone needs its own record. Set `public_ips` to the addresses that record must contain. With `[acme]`, Refresh in the panel requests a certificate after the name points at one of those addresses. Without `[acme]`, `cert_file` must already include the name. Browsers check the certificate against the hostname.

## Admin commands

Every admin command except `cert` takes `--config`.

```text
echom-server serve --config server.toml
echom-server cert --domain echom.test --out certs
echom-server user --config server.toml add alice
echom-server user --config server.toml add alice --no-ephemeral
echom-server user --config server.toml list
echom-server user --config server.toml ephemeral alice true
echom-server token --config server.toml create --user alice --name laptop
echom-server token --config server.toml list --user alice
echom-server token --config server.toml revoke TOKEN_ID
echom-server grant --config server.toml add --user alice --domain app.echom.test
echom-server grant --config server.toml add --user alice --domain '*.example.com'
echom-server grant --config server.toml list
echom-server grant --config server.toml remove app.echom.test
```

Quote wildcards so the shell does not expand them.

## Client

```text
echom http PORT [--host 127.0.0.1] [--domain NAME]
                [--server HOST:PORT] [--token TOKEN]
                [--tls-name NAME] [--ca-file ca.pem] [--insecure]
                [--config path]
```

`--tls-name` is required when `--server` is an IP, because the certificate is issued to a DNS name. `--insecure` skips verification. Prefer the CA file.

## Admin panel

`https://{base_domain}/` is the panel. Other hostnames stay tunnels. The interface is the React app in [`web/`](web/). `npm run build` there writes `web/dist`, and `echom-server` embeds that directory, so a server build does not need Node when `web/dist` is already present. The server starts with no administrator. The first visitor creates that account, with a username, a password, and an optional email. Later visitors sign in with a username or a confirmed email.

An administrator can add users, turn self-registration off, and save SMTP settings so a new email address receives a confirmation link. Saving mail settings checks that the server answers. A project administrator can connect a domain to that project and assign names inside it to members. Disconnecting a domain or removing a member takes back the names that belonged to that domain or project. Each person creates their own agent token on the Authtokens page. The token starts with `ehm_` and is shown once. A panel session cannot bind a tunnel.

The CLI still creates users, tokens, and grants. A user created only from the CLI has no password until one is set in the panel. `admin_token` in an older config file is ignored.

## Certificates

`echom-server cert` writes a private CA for local experiments. To have the server request a certificate itself, add an `[acme]` table. A `*.` name on that certificate is proven with DNS-01. Any other name in `acme.names` is proven with HTTP-01 on port 80. An exact custom hostname is different: after its A record points at `public_ips`, Refresh in the panel requests a certificate with TLS-ALPN-01 on the public TLS port. The staging Let's Encrypt directory is the one to try first. Details are in [Configuration](docs/configuration.md).

## Endpoint policy

`echom http 3000 --basic-auth user:password` answers `401` until the request carries that basic credential. The agent checks it locally and does not dial the local port on failure. `--allow-ip 203.0.113.4` or `--allow-ip 203.0.113.0/24` limits who can open the public connection. Both flags can be repeated. An empty allow list allows every address.

`echom tcp 22` forwards raw bytes to a port the server picks from `tcp_ports`. `--remote-port 10022` asks for that port. `--allow-ip` works on TCP tunnels too. Basic auth does not: it is an HTTP header.

`echom http 3000 --domain '*.example.com'` is one endpoint for that zone when a certificate containing `*.example.com` is already loaded. An exact hostname still wins over the wildcard.

Two agents of the same user may bind one hostname. Connections alternate between them. A second user cannot take the name while any of those agents holds it, including during the grace period after the last one disconnects.

Two servers with the same `peers` and `cluster_token` share that map. A visitor to either server reaches an agent connected to the other. The servers use one database and the same certificate.

## Not in this version

- HTTP/2 on the public edge. Offering it would break the byte splice.

## Development

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Set `ECHOM_TEST_POSTGRES` to a database URL to run the PostgreSQL store test as well. Agent and contributor conventions are in [AGENTS.md](AGENTS.md).

## Further reading

- [Architecture](docs/architecture.md)
- [Configuration](docs/configuration.md)
- [Measurements](docs/measurements.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
