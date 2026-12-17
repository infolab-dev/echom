# Configuration

Server and client settings are TOML. Relative paths are resolved from the directory that contains the config file, not from the process working directory.

Examples: [`examples/server.toml`](../examples/server.toml), [`examples/client.toml`](../examples/client.toml).

## Server

`echom-server serve --config server.toml`

| Key | Required | Meaning |
| --- | --- | --- |
| `listen` | yes | Socket address, for example `0.0.0.0:443` or `127.0.0.1:8443` |
| `base_domain` | yes | Zone for ephemeral names. At least two labels, such as `echom.example` |
| `data_dir` | yes | Directory for the SQLite file when `database_url` is omitted |
| `cert_file` | yes | PEM certificate chain presented to agents and visitors |
| `key_file` | yes | PEM private key for `cert_file` |
| `database_url` | no | SQLite or PostgreSQL URL. Default is `sqlite://{data_dir}/echom.db` |
| `grace_secs` | no | How long a released hostname stays with its last user. Default 20 |
| `public_ips` | no | Addresses a hostname outside `base_domain` must resolve to before it can be bound. Empty skips the check |
| `admin_token` | no | Ignored. Older configs may still set it. The panel is always the base-domain apex |
| `acme` | no | Table that makes `serve` obtain `cert_file` from an ACME directory. See below |
| `quic` | no | Listen for agent sessions on UDP at `listen`. Default true. `false` leaves agents on TLS |
| `tcp_ports` | no | Inclusive range, such as `10000-10020`, for `echom tcp`. The sockets use the IP of `listen`. Omit it to refuse TCP tunnels |
| `node_id` | no | Stable name of this process when `peers` is set. A new id is stored in `{data_dir}/node-id` when this is empty |
| `peers` | no | Listen addresses of the other echom servers that share the hostname map. Empty runs one process |
| `cluster_token` | with `peers` | Shared secret for those servers. Required when `peers` is not empty |

`database_url` must start with `sqlite:`, `postgres://`, or `postgresql://`.

```toml
database_url = "sqlite:///var/lib/echom/echom.db"
```

```toml
database_url = "postgres://echom:echom@127.0.0.1/echom"
```

An absolute SQLite path needs three slashes: the `sqlite://` scheme plus the absolute path. Create the PostgreSQL database and user before `serve`. The server applies the schema itself. It does not start PostgreSQL.

`user`, `token`, and `grant` read the same file so they open the same database as `serve`.

Two servers that list each other in `peers` share one database and the same `cert_file` and `cluster_token`. A visitor to either server reaches an agent connected to the other. A hostname is refused until every peer is connected. Raw TCP ports stay on the server that accepted that agent.

```toml
node_id = "edge-a"
peers = ["10.0.0.2:443"]
cluster_token = "replace-with-a-long-random-secret"
```

The panel is `https://{base_domain}/`. It is served whether or not `admin_token` is set. Until an administrator exists, that page asks for the first one. People then sign in with a username or a confirmed email and a password. The administrator can disable self-registration, create users, and save SMTP settings used to send confirmation links. SMTP is stored by the panel, not in this file. A project administrator connects domains and assigns them to members of that project. Tunnel hostnames still copy bytes and do not serve the panel.

The certificate must cover every hostname visitors will open. `echom-server cert --domain NAME --out DIR` writes a CA and a leaf for `NAME` and `*.NAME`. That is for development. On a VPS, either put a publicly trusted certificate in `cert_file` and `key_file`, or let `[acme]` write those files.

## ACME

```toml
[acme]
directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
contact = "mailto:admin@example.com"
http_listen = "0.0.0.0:80"
names = ["echom.example", "*.echom.example", "app.example.com"]

[acme.dns]
api = "http://127.0.0.1:8088"
username = "from-the-acme-dns-registration"
password = "from-the-acme-dns-registration"
fulldomain = "registration-id.acme.example"
```

`directory` is the ACME directory URL. Start with the Let's Encrypt staging directory. `contact` is a `mailto:` address. `names` are the subject alternative names of `cert_file`. Omit `names` when that file is already valid and only custom hostnames should be issued. A name that starts with `*.` uses DNS-01 and requires `acme.dns`. Any other listed name uses HTTP-01. `http_listen` defaults to `0.0.0.0:80` when an exact name is present, and the CA must be able to open that port for `/.well-known/acme-challenge/`. The listener closes after the certificate is saved.

`prepare` is an optional command. Before requesting a certificate for a custom hostname, echom runs it with that hostname as the only argument and waits up to 30 seconds. Use it when a proxy must learn the name before the CA connects to port 443. A non-zero exit cancels the request.

`acme.dns` is an [acme-dns](https://github.com/joohoi/acme-dns) registration. Publish a CNAME from `_acme-challenge.{zone}` to `fulldomain` before the first request. The account key is written to `{data_dir}/acme/account.json` and is shown once in that file, not in the log. Keep the config file private: it contains the acme-dns password.

`serve` requests a certificate when `cert_file` is missing or expires within 14 days, writes it, and then listens with that file. The next renewal happens the next time the process starts.

A hostname outside `base_domain` is a custom name. The grant is checked first. When `public_ips` is set, at least one address from DNS must be in that list. For an exact name, the panel shows the records and a Refresh button. Refresh resolves the name, and when it points at `public_ips` echom requests a TLS-ALPN-01 certificate on the public TLS port. The CA must be able to open that port for the new name. The certificate is stored under `{data_dir}/custom-certs/{hostname}/` and does not replace `cert_file`. Later connections present it for that SNI and keep the base certificate for every other name. Binding the name does the same request if the certificate is not already current. A one-label grant `*.example.com` does not by itself request a wildcard certificate. When a certificate that contains that name is already loaded, `echom http --domain '*.example.com'` is one endpoint for every single label under the zone. Quote the pattern so the shell does not expand it. A name under the base domain cannot be bound this way.

## Client

`echom` reads `--config`, or `~/.config/echom/config.toml` when that file exists. Command-line flags override the file.

| Key | Required | Meaning |
| --- | --- | --- |
| `server` | yes | `host`, `host:port`, or an IP and port. Port defaults to 443 |
| `token` | yes | The `ehm_…` value printed by `token create` |
| `tls_name` | when `server` is an IP | DNS name on the server certificate, used as SNI |
| `ca_file` | no | PEM CA to trust in addition to the WebPKI roots |
| `insecure` | no | Skip certificate verification. Default false |

When `server` is a hostname, `tls_name` defaults to that hostname. Connecting to `127.0.0.1:8443` still needs `tls_name` (or `--tls-name`) so SNI matches the certificate, for example `echom.test`.

`--ca-file` on the command line replaces `ca_file` from the config. A path in the file is relative to the config file.

`--transport` is `auto` (the default), `quic`, or `tcp`. `auto` gives the QUIC handshake 700 ms and then uses TLS. The server must be listening on UDP for QUIC. `quic = false` in the server config turns that socket off.

`echom http` accepts `--basic-auth user:password` and `--allow-ip`. The password stays on the developer machine. `echom tcp PORT` publishes a raw port from `tcp_ports`. `--remote-port` asks for one port in that range. `--allow-ip` takes an address or a CIDR such as `203.0.113.0/24`, and can be repeated. An empty list allows every visitor.

## DNS

Visitors resolve the public hostname to the VPS, then open TLS on `listen`.

- Ephemeral names and grants under the base domain need an `A` or `AAAA` record for the apex and for `*.base_domain`.
- A grant such as `app.example.com` or `*.example.com` needs an `A` or `AAAA` record for each hostname a user will bind. `public_ips` is the list of addresses those records must contain. Leave it empty to skip the check, which is what a development server does.
- With `[acme]`, Refresh on `app.example.com` requests a certificate once an A or AAAA record points at `public_ips`. Without `[acme]`, `cert_file` or a file under `custom-certs` must already include it.

The server does not update DNS.
