# TLS Chatroom Server (`tls_server`)

An encrypted, multithreaded TCP/TLS chatroom server written in Rust for CMPT 352. It preserves the full Chatroom Protocol on port `3500` over TLS using `native-tls`, `cert.pem`, and `certs/key.pem`.

## Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) (`edition = "2024"`, Rust 1.85+)
- OpenSSL (to generate or inspect certificates and test with `openssl s_client`)
- Docker (optional, for running the server inside a container)

## Generating `cert.pem` and `certs/key.pem`

The server binds `0.0.0.0:3500` so clients on other hosts on your network (not just `localhost`) can connect. Include all hostnames and IP addresses clients will use in Subject Alternative Names (`subjectAltName`), and generate a PKCS#8 private key (`-----BEGIN PRIVATE KEY-----`) at `certs/key.pem` (gitignored, never committed):

```powershell
New-Item -ItemType Directory -Force -Path certs | Out-Null
openssl req -x509 -newkey rsa:2048 -nodes `
  -keyout certs/key.pem -out cert.pem -days 365 `
  -subj "/CN=localhost" `
  -addext "subjectAltName=DNS:localhost,DNS:<YOUR_HOSTNAME>,IP:127.0.0.1,IP:::1,IP:<YOUR_LAN_IP>" `
  -addext "basicConstraints=critical,CA:TRUE" `
  -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" `
  -addext "extendedKeyUsage=serverAuth"
```

Distribute **`cert.pem`** (never `certs/key.pem`) to any remote client that needs to verify the server.

## Build, Run, and Test

Run from inside `Chatroom/tls_server` (or set `TLS_CERT_PATH` and `TLS_KEY_PATH`):

```powershell
cargo run
cargo test
```

## Running with Docker

After generating `cert.pem` and `certs/key.pem`:

```powershell
docker build -t chatroom-tls-server .
docker run --name TlsChatServer -d -p 3500:3500 chatroom-tls-server
```

## Testing with `openssl s_client`

Protocol lines must end with `\r\n`.
- On **Windows** (`cmd` / PowerShell / Cmder), pressing Enter already sends `\r\n` (do **not** pass `-crlf`, or OpenSSL will double it to `\r\r\n`).
- On **macOS / Linux**, pass `-crlf` so Enter (`\n`) is converted to `\r\n`.

Use `-CAfile cert.pem -verify_return_error` to verify the server certificate:

```powershell
# Windows (localhost)
& "C:\Program Files\Git\mingw64\bin\openssl.exe" s_client -connect localhost:3500 -CAfile cert.pem -verify_return_error -quiet
```

```bash
# macOS / Linux (from another host on your network after copying cert.pem)
openssl s_client -connect <SERVER_IP>:3500 -CAfile cert.pem -verify_return_error -crlf -quiet
```
