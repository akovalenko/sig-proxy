# sig-proxy

TLS-in-TLS proxy for Signal traffic. Terminates an outer TLS connection, prereads the inner TLS ClientHello to extract the SNI, validates it's a `*.signal.org` subdomain, then forwards to the target via SOCKS5 or directly.

## Build & Run

```bash
go build ./...
./sig-proxy -cert fullchain.pem -key privkey.pem [-key privkey.pem] [-socks5 127.0.0.1:1080] [-listen :443]
```

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-listen` | `:443` | Listen address |
| `-cert` | (required) | TLS certificate PEM (fullchain) |
| `-key` | (required) | TLS private key PEM |
| `-socks5` | `` | SOCKS5 proxy (empty = direct) |
| `-cert-ttl` | `10s` | Cert cache TTL before reload |
| `-inner-timeout` | `5s` | Timeout for inner ClientHello |

## Architecture

- `signal-proxy.go` — single file, all logic
- `sni-proxy3.go.txt` — reference implementation (SNI prereading patterns)
- Cert reloading: `GetCertificate` callback reloads after TTL; serves stale cert on reload error
- SNI capture: TeeReader + `tls.Server`/`GetConfigForClient` abort; captured bytes replayed to upstream
- SOCKS5: hostname forwarded to proxy for remote DNS resolution
