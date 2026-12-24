# Architecture

echom is one Rust process on the server and one Rust process on the developer machine. A second server can share the hostname map. The database is consulted when an agent connects or binds a name, and when someone uses the panel on the base-domain apex. A tunnel request never waits on SQLite or PostgreSQL.

## Processes

| Binary | Role |
| --- | --- |
| `echom-server` | TLS listener, hostname map, control-plane store, admin CLI |
| `echom` | Agent. Opens one session and forwards a local TCP port |

Crates:

- `echom-proto` — frames, the Yamux driver, and the QUIC session
- `echom-server` — listener, store, grants, router
- `echom-cli` — config and `echom http`

## Public edge

The server listens on one TCP port. After the TLS handshake it looks at ALPN:

- `echom/1` is an agent.
- `http/1.1` is a visitor.

HTTP/2 is not offered. A tunnel hostname is not parsed as HTTP. The server looks up the client SNI in an in-memory map, opens one multiplexed stream to that agent, writes a short preamble, waits for an ack, and then copies bytes in both directions. WebSocket and SSE are ordinary bytes on that connection, so the local server handles them itself.

The base-domain apex is the panel, not a tunnel. It is the only hostname that speaks HTTP. The page is a React application embedded from `web/dist`; its JSON API is under `/api`. Until an administrator exists, the page asks the visitor to create one. After sign-in the panel manages users, projects, domains, agent tokens, signup, and SMTP. Disconnecting a domain, deleting a project, or removing a member also removes the hostname grants that belonged to that domain or project. A panel session is `ehs_` plus 32 random bytes and is stored as SHA-256. It cannot bind a hostname. An agent token stays `ehm_`.

Unknown tunnel names get `404` with the body `no tunnel`. A failed stream or ack gets `502`. A visitor address outside the endpoint's allow list gets `403` and does not open a stream. An empty allow list allows every address.

## Agent session

The agent prefers QUIC. The UDP socket is the same address as the TCP listener, and the ALPN is `echom/1`. Each QUIC stream carries the same frames a Yamux stream carries: the agent opens one control stream, and the server opens one stream per public connection. If the QUIC handshake does not finish within 700 ms, or the server was started with `quic = false`, the agent connects with TLS and Yamux instead. `--transport tcp` skips QUIC. `--transport quic` does not fall back.

On TLS, the agent opens one Yamux control stream. Control frames are a big-endian length and a JSON body, at most 64 KiB.

The first message is `hello` with protocol version 1 and the token. The server answers `hello_ok` with a session id and the base domain, or `hello_err`.

`bind` asks for a hostname, or for a random one when the hostname is omitted. The agent chooses the tunnel id and remembers which local host and port that id means. The server never sends a dial address. On success the server answers `bind_ok` with the public URL.

Each visitor causes the server to open a new stream on one agent session, whether the session is QUIC or Yamux. The preamble is version, kind, and the tunnel id. The agent acks and then copies bytes to the local port it stored for that id. Several agents of the same user may bind one hostname. Each connection takes the next live agent, in the order they bound. Binding the same tunnel again replaces that agent instead of adding a second copy. When one agent disconnects, the others keep the name. The grace period starts when the last agent of that user is gone. Another user cannot take the name until that window ends. The default grace is 20 seconds. A raw TCP port stays a single listener.

Visitors to an HTTPS endpoint still arrive on TCP. The public splice does not parse HTTP and does not switch to QUIC. A localhost comparison of the two agent transports is in [measurements](measurements.md).

`echom tcp` asks for a raw TCP port instead of a hostname. The server listens on one port from `tcp_ports`, on the same address as the TLS listener, and copies bytes with no TLS and no HTTP. The public URL is `tcp://base_domain:port`. Without `tcp_ports`, the bind is refused. The port stays reserved for the grace period after the session ends, so another user cannot take it immediately.

`--basic-auth user:password` is checked by the agent, on the first HTTP request of a connection, before it dials the local port. A missing or wrong password gets `401` and the local port is not contacted. The expected password is not sent to the server. `--allow-ip` is a single address or a CIDR. The server compares it with the visitor's TCP address before opening a stream. Both flags can be repeated.

TCP sockets use `TCP_NODELAY` and a 30 second keepalive.

## Who may bind a name

The decision is, in order:

1. The base domain itself is never a tunnel.
2. An exact grant wins, including over a reserved label. The grant owner must be this user.
3. Otherwise a wildcard `*.parent` covers exactly one label (`app.example.com`, not `a.b.example.com`). The owner must be this user.
4. Otherwise a single label under the base domain is allowed when the user may mint ephemeral names and the label is not reserved.
5. Otherwise the bind is rejected.

Reserved labels, unless an exact grant overrides them: `www`, `admin`, `api`, `mail`, `ftp`, `ns1`, `ns2`, `smtp`, `imap`, `pop`, `autoconfig`.

Hostnames are stored lowercase, without a trailing dot.

A name under `base_domain` is accepted once the grant allows it. A name outside that zone is a custom hostname. After the grant check, and only when `public_ips` is not empty, DNS for that hostname must include one of those addresses. The lookup runs on bind, not on each visitor connection. An empty `public_ips` skips the lookup so a development server can use names that do not resolve.

## Database

The schema is one SQL file and uses types both engines accept. Flags and timestamps are text. Placeholders are written as `$1`, `$2`, and rewritten to `?1`, `?2` for SQLite.

Tables: `users`, `tokens`, `grants`, `sessions`, `projects`, `project_members`, `domains`, `settings`, `email_tokens`, `schema_migrations`.

An agent token is `ehm_` plus 32 random bytes, hex encoded. The store keeps SHA-256 only. Revocation sets `revoked_at`. A panel password is an Argon2 hash. Email confirmation uses a separate `ehv_` secret. Signup and SMTP settings live in `settings`. The SMTP password is stored so the server can send mail, and the API does not return it.

SQLite runs in WAL mode with foreign keys and a 5 second busy timeout. The PostgreSQL pool is small on purpose: the control plane is not the hot path. Set `ECHOM_TEST_POSTGRES` to a database URL to run the PostgreSQL store test. CI runs the SQLite test only.

## Certificates

`echom-server cert` writes a development CA and a leaf signed by that CA. The leaf has the base domain and `*.base` as subject alternative names. The client trusts `ca.pem`.

When `[acme]` is set and `acme.names` is not empty, `serve` obtains `cert_file` from that directory before it listens. A name starting with `*.` is authorized with DNS-01 through the configured acme-dns endpoint. Every other listed name is authorized with HTTP-01 on `http_listen`, which is a separate plain HTTP socket and is open only while that certificate is being issued. An empty `acme.names` leaves the certificate already on disk in place. The account key is stored under `data_dir` and is not logged. A certificate that expires within 14 days is renewed the next time the process starts, when `acme.names` lists its names.

An exact custom hostname is authorized with TLS-ALPN-01 on the public TLS port. The panel's Refresh checks that the name resolves to `public_ips`, optionally runs `acme.prepare` with that hostname, and then asks the CA to connect. The handshake answers `acme-tls/1` with a short-lived certificate and, after the order completes, loads the issued certificate into the SNI map. The same issuance runs if an agent binds the name before Refresh. Files land in `{data_dir}/custom-certs/{hostname}/` and are loaded again at startup. Issuance is serialized. The server does not request a wildcard certificate for a custom zone. A visitor who does not offer `acme-tls/1` never sees the challenge certificate.

If a loaded certificate already contains `*.example.com`, either as a name on `cert_file` or as a DNS name in `custom-certs`, the owner of the grant `*.example.com` can bind that pattern. One tunnel then receives every one-label name under the zone. `shop.example.com` and `other.example.com` share it. `a.b.example.com` does not. An exact route, including one held through the grace period, is used instead of the wildcard. The pattern cannot cover the base domain. The server does not check DNS or issue a certificate for the pattern.

## Inspector

`echom http` listens on `127.0.0.1:4040` and shows the HTTP requests it forwarded. The page and its JSON stay in the agent process. Bodies are kept in memory, at most 64 KiB each and at most 100 exchanges. A WebSocket is recorded as the upgrade and then left alone. `--inspect` changes the loopback address. `--no-inspect` turns capture off. An address that is not loopback is rejected.

The server does not parse these requests and does not write them to the database or the log.

## Second server

`peers` lists the other servers' listen addresses, and `cluster_token` is the shared secret. Both processes use the same `cert_file`: a peer connection is accepted only when the other side presents that certificate and the token. The agent still dials whichever server it can reach. Users, tokens, and grants come from one shared database.

Binding, releasing, and disconnecting update the other server's in-memory map over a Yamux session on ALPN `echom-peer/1`. A visitor is answered from that map. If the chosen agent is connected to the other server, the process that accepted the visitor opens one stream to it, and that server opens the agent stream. The lookup does not read the database. A hostname bind waits until every configured peer is connected, so the two processes cannot give the name to two users. When a peer disconnects, its names enter the grace period. A raw TCP port stays on the server that accepted the agent.

## Limits

One server accepts at most 4096 public and agent handshakes in flight, via a semaphore. Hello, bind, and the data-stream ack each time out after 10 seconds.
