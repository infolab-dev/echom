# Measurements

One run of `cargo run --release -p echom-measure` on 2026-12-16. The machine is Darwin arm64, Apple M2 Max, 32 GiB. Visitors stay on TCP. The two rows differ only in the agent session.

| Transport | Idle RSS | API p99 | API p99 during a download |
| --- | ---: | ---: | ---: |
| TLS + Yamux | 12,704 KiB | 4.909 ms | 2.827 ms |
| QUIC | 13,088 KiB | 6.559 ms | 2.389 ms |

The server is a child process. Idle RSS is `ps -o rss=` for that process, taken 200 ms after the agent has bound a name and before any visitor connects. Each API sample is a new TLS connection, one `GET /api`, and a two-byte body, repeated 30 times in order. p99 is the sorted sample at index `(30 - 1) * 99 / 100`, which is the 29th.

The download is one `GET /blob` of 2 MiB. The visitor reads 8 KiB and then waits 20 ms, and the 30 API samples run during that wait. Both second series are lower than the first. The first series pays for a cold process, and thirty localhost samples do not separate the two transports. The figure to keep is that a slow download on the same agent did not raise the API p99.
