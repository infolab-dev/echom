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

`database_url` must start with `sqlite:`, `postgres://`, or `postgresql://`.

```toml
database_url = "sqlite:///var/lib/echom/echom.db"
```

```toml
database_url = "postgres://echom:echom@127.0.0.1/echom"
```

An absolute SQLite path needs three slashes: the `sqlite://` scheme plus the absolute path. Create the PostgreSQL database and user before `serve`. The server applies the schema itself. It does not start PostgreSQL.

`user`, `token`, and `grant` read the same file so they open the same database as `serve`.

The certificate must cover every hostname visitors will open. `echom-server cert --domain NAME --out DIR` writes a CA and a leaf for `NAME` and `*.NAME`. That is for development. On a VPS, put a publicly trusted certificate in `cert_file` and `key_file`.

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

## DNS

Visitors resolve the public hostname to the VPS, then open TLS on `listen`.

- Ephemeral names and grants under the base domain need an `A` or `AAAA` record for the apex and for `*.base_domain`.
- A grant such as `app.example.com` or `*.example.com` needs records for those names as well, and the server certificate must include them.

The server does not update DNS.
