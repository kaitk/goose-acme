# goose-acme

ACME for [Goose](https://github.com/aardappel/goose): a server gets and renews its own
certificates from Let's Encrypt, or any ACME CA, through HTTP-01 on port 80, or
TLS-ALPN-01 on the port it already serves, so one binary can face the internet without
Caddy or nginx. The package does no network I/O: the
program's values carry each HTTPS request and serve each challenge, and the module
`acme.socket` carries them with
[goose-http](https://github.com/kaitk/goose-http)'s HTTP client. Keys, signatures,
and certificates are [goose-tls](https://github.com/kaitk/goose-tls)'s; SHA-256 is
[goose-hash](https://github.com/kaitk/goose-hash)'s.

Its cache keeps rustls-acme's layout, or Go's autocert's, as Thruster keeps it, so a
server that moves from either keeps its account and certificates. The module
`acme.serve` runs it all for a goose-http server: a lane that orders and renews, and a
chooser in each worker that answers the challenges and swaps in each new certificate.

How it works is in [architecture](docs/architecture.md), the choices behind it in
[decisions](docs/decisions.md), and the plan in [tasks](tasks/README.md).

## Status

🟢 works · 🟡 partial or next · 🔴 not yet

| | Feature | Notes |
|---|---|---|
| 🟢 | Orders (RFC 8555) | Account, order, authorizations, finalize, and the chain; ES256 JWS; `badNonce` retried; tested against Pebble 2.8.0. |
| 🟢 | TLS-ALPN-01 (RFC 8737) | The challenge certificate from goose-tls, served by the program between `challenge_start` and `challenge_end`. Pebble validates it. |
| 🟢 | HTTP-01 (RFC 8555, section 8.3) | The key authorization, served by the program at `/.well-known/acme-challenge/<token>` between the same two; a token that isn't base64url fails the order. Pebble validates it. |
| 🟢 | Fallback between the two | Both are on: when the CA finds HTTP-01 invalid, a new order tries TLS-ALPN-01. `disable_http_challenge` and `disable_tlsalpn_challenge` turn one off. Tested against Pebble. |
| 🟢 | Renewal | Two thirds into the certificate's validity, with the cached account. |
| 🟢 | The cache | rustls-acme's file names and formats, or autocert's (`Settings.autocert`), each read both ways; directory 0700 and files 0600; each file written whole or not at all. |
| 🟢 | External account binding | `Settings.eab_kid` and `eab_key`; Pebble checks it. |
| 🟢 | Over goose-http's HTTP client | `acme.socket`, for a lane. |
| 🟢 | A goose-http server answering challenges | `acme.serve`: a lane mails each worker the challenges and the certificates, which take effect at the next ClientHello, or for HTTP-01 at the next request `acme::answer` is given; beside certificates of the program's own, and with port 80 on a thread of its own, where it has them; tested against Pebble with both, renewing while it serves. Needs goose-http `v0.8.31`. |
| 🟡 | Let's Encrypt | Its staging service reached through `acme.socket`: directory, nonce, account, and an order it refused by policy (2026-10-22). A whole certificate needs a public server answering challenges (task 001). |
| 🔴 | DNS-01, wildcards | Out of scope ([decisions](docs/decisions.md#scope)). |

## Quick start

A program declares the package in its root file at a tag, with goose-tls and
goose-hash, which it needs, and goose-http for `acme.socket`. It builds with OpenSSL's
headers and libraries installed, as goose-tls asks
([development](docs/development.md#toolchain)):

```goose
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@v0.0.11";
import http from "github.com/kaitk/goose-http@v0.8.31";
import acme from "github.com/kaitk/goose-acme@v0.0.7";
import acme.socket;

// What the program serves while the CA checks it.
struct Challenges { names: u8[..512] }
fn acme::challenge_start(s: Challenges&, c: acme::Challenge) {
    match c {
        // What the TLS server answers acme-tls/1 with: tls::choose_context moves
        // such a connection to a context from t.certificate and t.key.
        TlsAlpn01 t => { ... },
        // What port 80 answers /.well-known/acme-challenge/<h.token> with:
        // h.key_authorization.
        Http01 h => { ... },
    }
}
fn acme::challenge_end(s: Challenges&, c: acme::Challenge) { ... }

fn main() {
    let contacts = ["mailto:ops@example.com"];
    let domains = ["example.com", "www.example.com"];
    let s = acme::Settings { directory: acme::LETS_ENCRYPT, contacts: contacts,
                             domains: domains, cache: "/var/lib/app/acme" };
    var challenges = Challenges { .. };
    let failed = acme::run() {
        var io = acme::socket(10000);                  // each wait at most 10 s
        defer acme::free(io);
        let pem, renew_at = acme::certificate(io, challenges, s);
        let ctx, ok = tls::server(acme::chain_of(pem), acme::key_of(pem), ["http/1.1"]);
        // serve with ctx until renew_at, then call again
    };
    for e in failed { print("ACME: ", e.message); }
}
```

```sh
goose build server.goose
```

The tag `v0.0.7` has everything marked 🟢 in the table above, and reaches Let's Encrypt's
directory by name. `test/live/pebble.goose` is a whole program against Pebble,
`test/live/serve.goose` a goose-http server on `acme.serve`, and
`test/live/serve_beside.goose` one with a certificate of its own beside the lane's
([architecture](docs/architecture.md#a-goose-http-server-acmeserve)).

Changed since `v0.0.6`, on `acme.serve`: `serve` takes the certificates as text of their own,
`plan_certificate` adds to that text, `answer` takes no server and leaves a token it
doesn't know to the program, and an order tries HTTP-01 first, so a server that doesn't
call `answer` on port 80 sets `Plan.disable_http_challenge`.

## API

All in namespace `acme`; each call's contract is in
[architecture](docs/architecture.md).

| Call | Does |
|---|---|
| `Settings { directory, contacts, domains, cache, autocert, eab_kid, eab_key, disable_http_challenge, disable_tlsalpn_challenge }` | The CA's directory URL, contact URIs, DNS names, the cache's directory (`""` for none) and whether it's in autocert's layout, the external account binding's key identifier and base64url key, and the challenge types not to try |
| `Challenge` | What a program serves for the CA: `TlsAlpn01 { name, certificate, key }` or `Http01 { name, token, key_authorization }` |
| `LETS_ENCRYPT`, `LETS_ENCRYPT_STAGING` | Let's Encrypt's directory URLs |
| `certificate(io, challenges, s) -> pem, renew_at` | The cached certificate while it's before its renewal time, or a new one; `renew_at` in seconds since the epoch |
| `retry_after` | After `certificate` failed, the fewest seconds to wait before calling it again, on this thread |
| `cached(s) -> pem, renew_at` | The cached certificate, with no request; empty when there's none |
| `key_of(pem)`, `chain_of(pem)` | The key's PEM, and the chain's, for `tls::server` |
| `validity(pem) -> not_before, not_after, ok` | The first certificate's dates |
| `run() { ... } -> Error[]`, `fail(message)` | Errors: a failing call leaves the innermost `run` with an `Error` |
| `socket(ms)`, `socket(ca, ms)`, `free(io)` | In `acme.socket`: an `io` over goose-http's client, trusting OpenSSL's store or `ca` |
| `account_made` | Whether `certificate` has made a new account, on this thread, until the program clears it |
| `Plan`, `plan_certificate(certificates, names)`, `serve(p, certificates) -> Service, error`, `stop(service)`, `placeholder() -> tls::Context, error` | In `acme.serve`: the lane, and the context that refuses a name with no certificate |
| `tls_server(service)`, `release(server)`, or `join(service, with_tls)`, `choose(conn) -> bool`, `leave()` | In `acme.serve`: each worker's TLS server, or the same for a chooser of the program's own |
| `answer(req, out) -> bool` | In `acme.serve`: a worker's answer to an HTTP-01 request |

## Layout

```text
acme.goose      the package's entry: Settings, Response, run, and fail
order.goose     the flow: certificate, cached, and the requests
jws.goose       base64url, the JWK, and signed requests
der.goose       PEM, and a certificate's dates
cache.goose     rustls-acme's layout, autocert's, and their modes
socket.goose    the module acme.socket: an io over goose-http's http.client
serve.goose     the module acme.serve: the lane, and each worker's side of it
shim/mode.c     chmod, until Goose's os module sets modes
test/           the tests by area, the fake CA, and test/live/, which needs Pebble
scripts/        the Goose pin, the test scripts, and the Pebble run
docs/           architecture, decisions, development setup, Goose findings
tasks/          task tracking (tasks/README.md)
```

## Pins

| What | Pin | Why |
|---|---|---|
| Goose compiler | `aardappel/goose` release `v2026.6` (`052dc6f`), which the scripts fetch ([setup](docs/development.md#set-up-the-goose-compiler)) | An official release builds the same on every platform |
| goose-tls | `github.com/kaitk/goose-tls@v0.0.11` | P-256 keys, ES256, the CSR, the challenge certificate, and client TLS |
| goose-hash | `github.com/kaitk/goose-hash@v0.0.10` | SHA-256 |
| goose-http | `github.com/kaitk/goose-http@v0.8.31`, in `socket.goose`, `serve.goose`, and the programs that import them | Its HTTP client, `http.client`, for `acme.socket`; its TLS server and mail, for `acme.serve` |
| Pebble | `v2.8.0`, in `scripts/pebble.sh` | The live test's CA |

## Credits

The package implements RFC 8555 (ACME), RFC 8737 (TLS-ALPN-01), RFC 7515 and RFC 7638
(JWS and the JWK thumbprint) from their text. Its cache follows
[rustls-acme](https://github.com/FlorianUekermann/rustls-acme) 0.15's `DirCache`, or
[autocert](https://pkg.go.dev/golang.org/x/crypto/acme/autocert)'s. Its
live test runs against Let's Encrypt's [Pebble](https://github.com/letsencrypt/pebble).

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT), at your option. Unless you state otherwise, any
contribution you submit for inclusion, as defined in the Apache-2.0 license, is
licensed the same way, without any additional terms or conditions.
