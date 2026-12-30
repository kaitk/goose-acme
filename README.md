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
`acme.serve` runs it all for a goose-http server: a lane, a thread of its own, orders and
renews a certificate for each name and puts it in goose-tls's table, from which every
worker chooses.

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
| 🟢 | A goose-http server's certificates | `acme.serve`: one certificate a name, each ordered, cached, renewed, and retried on its own, and set in a `tls::Table` that the workers choose from; `acme::answer` for port 80; a start with the CA down, from the cache; and a stop that ends an order. Tested against Pebble, renewing while it serves. |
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
import tls from "github.com/kaitk/goose-tls@v0.0.12";
import http from "github.com/kaitk/goose-http@v0.10.0";
import acme from "github.com/kaitk/goose-acme@v0.0.9";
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
        var io = acme::socket(30000);                  // each request at most 30 s
        defer acme::free(io);
        acme::limit(io, 180000);                       // and all of them 180 s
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

A goose-http server uses `acme.serve` instead, which needs no such loop or hooks
([architecture](docs/architecture.md#a-goose-http-server-acmeserve)).
`test/live/pebble.goose` is a whole program with `acme.socket`,
`test/live/serve.goose` one with `acme.serve`, and `test/live/serve_http.goose` one that
answers HTTP-01 too.

The tag `v0.0.9` has everything marked 🟢 in the table above. Since `v0.0.8` it only moves to
goose-http `v0.10.0`. Changed from `v0.0.7` to `v0.0.8`, on
`acme.serve`: the lane sets each name's certificate in a `tls::Table`, in place of mail to
each worker, so `tls_server`, `join`, `choose`, `leave`, and `plan_certificate` are gone, and
the server's chooser calls `tls::choose`; `serve` takes the names and the table, `answer` the
service, and `stop` a time limit. Each name has an order of its own.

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
| `account_made`, `terms` | Whether `certificate` has made a new account, on this thread, until the program clears it, and the URL of the CA's terms of service, which that agrees to |
| `socket(ms)`, `socket(ca, ms)`, `limit(io, ms)`, `free(io)` | In `acme.socket`: an `io` over goose-http's client, trusting OpenSSL's store or `ca`, each request within `ms`, and all of them within `limit`'s |
| `Plan { directory, cache, ca, protocols }`, `serve(p, names, table) -> Service, error` | In `acme.serve`: sets the cached certificates in `table`, and starts the lane that orders and renews them |
| `placeholder() -> tls::Context, error` | In `acme.serve`: the context to accept connections from, before a chooser moves them |
| `answer(service, req, out) -> bool` | In `acme.serve`: port 80's answer to an HTTP-01 request |
| `stop(service, ms) -> bool` | In `acme.serve`: ends the lane, and says whether it has ended |
| `names_error(names) -> error` | In `acme.serve`: why `serve` would refuse `names`, or empty |

## Layout

```text
acme.goose      the package's entry: Settings, Response, run, and fail
order.goose     the flow: certificate, cached, and the requests
jws.goose       base64url, the JWK, and signed requests
der.goose       PEM, and a certificate's dates
cache.goose     rustls-acme's layout, autocert's, and their modes
socket.goose    the module acme.socket: an io over goose-http's http.client
serve.goose     the module acme.serve: the lane that keeps a tls::Table's certificates
lane.goose      what the lane shares with other threads: its stop and the open challenge
shim/lane.c     lane.goose's lock and state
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
| goose-tls | `github.com/kaitk/goose-tls@v0.0.12` | P-256 keys, ES256, the CSR, the challenge certificate, client TLS, and the table |
| goose-hash | `github.com/kaitk/goose-hash@v0.0.10` | SHA-256 |
| goose-http | `github.com/kaitk/goose-http@v0.10.0`, in `socket.goose`, `serve.goose`, and the programs that import them | Its HTTP client, `http.client`, for `acme.socket`; its requests and replies, for `acme::answer` |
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
