# Architecture

How goose-acme works, for a program that uses it. The reasons are in
[decisions](decisions.md).

## The flow

`acme::certificate(io, challenges, settings)` returns a certificate for
`settings.domains` and the time to renew it, in seconds since the epoch. When the
cache holds one before its renewal time, it returns that and makes no request.
Otherwise it orders one from `settings.directory` (RFC 8555, section 7):

1. `GET` the directory, then `HEAD` its `newNonce` for the first nonce.
2. Load the account key from the cache, or make a P-256 key and cache it. `POST`
   `newAccount` with it, which creates the account or finds the existing one; its URL
   signs every later request. With `settings.eab_kid` and `eab_key`, the payload binds
   the account to the CA's (RFC 8555, section 7.3.4): a JWS of the account's JWK with
   `HS256` under the key, which is base64url, as the CA gives it.
3. `POST` `newOrder` with the domains.
4. For each authorization that isn't valid yet, answer its challenge of the order's type:
   call `challenge_start`, `POST` the challenge, poll the authorization until it isn't
   `pending`, and call `challenge_end`. TLS-ALPN-01 (RFC 8737) serves a certificate made
   for the key authorization's SHA-256. HTTP-01 (RFC 8555, section 8.3) serves the key
   authorization itself, the token, a dot, and the account key's thumbprint (RFC 7638),
   at a path that ends in the token, which must be base64url.
5. Poll the order until it is `ready`, make the certificate's key and a CSR, `POST`
   `finalize`, and poll until the order is `valid`.
6. `POST`-as-`GET` the certificate. The result is the key's PEM, a blank line, and the
   chain, which the cache stores; in autocert's layout, no blank line, and nothing
   after the chain.

Every request but the first two is a JWS signed with ES256 by goose-tls, with the
account key as a JWK in `newAccount` and the account URL after.

## The program's values

The flow calls these overloads, which the program defines for its own types, or takes
from `acme.socket`:

| Call | Does |
|---|---|
| `acme::exchange(io, method, url, body, r: acme::Response&)` | One HTTPS request: `GET`, `HEAD`, or a `POST` of `body` as `application/jose+json`. Fills `r` with the status, `Location`, `Replay-Nonce`, `Retry-After`, and the body, or leaves through `acme::fail` |
| `acme::wait(io, seconds)` | Before polling a status again |
| `acme::now(io) -> i64` | Seconds since the epoch |
| `acme::challenge_start(challenges, c: acme::Challenge)` | Serve `c` until `challenge_end`. `TlsAlpn01 { name, certificate, key }`: answer a TLS handshake for `name` that offers ALPN `acme-tls/1` with this certificate, as PEM. `Http01 { name, token, key_authorization }`: answer `GET /.well-known/acme-challenge/<token>` on port 80 with `key_authorization` |
| `acme::challenge_end(challenges, c: acme::Challenge)` | Stop serving `c` |

Both values are passed by reference, so overloads can keep
state in them. An overload that calls `acme::fail` needs a parameter without a type, as
`acme.socket`'s `exchange` has, or a program that never calls `acme::certificate`
doesn't build ([findings](goose-findings.md)).

A server on goose-tls answers the challenge with `tls::choose_context`: at the
`HELLO` pause, a connection that offers `acme-tls/1` for a name being challenged moves
to a context made from the challenge's certificate and key (goose-tls's
[architecture](https://github.com/kaitk/goose-tls/blob/main/docs/architecture.md#a-context-per-connection)).
A server behind a proxy that ends TLS, such as Cloudflare, never sees that handshake,
and answers HTTP-01 on port 80 instead, which the proxy passes on.

## Which challenge an order uses

Both types are on ([why](decisions.md#scope)). An order uses one type for all its
authorizations: HTTP-01. When the CA finds that challenge invalid, or offers none of that
type, `certificate` makes one new order through TLS-ALPN-01. Any other failure, such as a
CA that can't be reached or refuses the order, ends the call, since the other type
wouldn't help. Both orders use one account. When both fail, the error gives both reasons.

After a failure, `acme::retry_after` is the fewest seconds to wait before the next call,
on this thread: the CA's `Retry-After` when it answered 429 or 503, at least 6 minutes
when a challenge was refused, and 0 otherwise.

A type the program can't answer costs a failed attempt when it's tried, and Let's Encrypt
limits those for each name, so a program that can answer only one turns the other off
with `disable_http_challenge` or `disable_tlsalpn_challenge`.

`acme::account_made` is true once `certificate` has made a new account on this thread,
until the program clears it: an account accepts the CA's terms of service.

## HTTPS through acme.socket

The module `acme.socket` defines all of `io`'s calls on `acme::Socket`, which holds a
session of goose-http's `http.client`
([its API](https://github.com/kaitk/goose-http/blob/main/docs/api.md#an-http-client)),
each wait limited to the milliseconds given: `acme::socket(ms)` trusts OpenSSL's store
of certificate authorities, and `acme::socket(ca, ms)` only `ca`'s certificates, for a
test CA. Its `exchange` sends a GET, a HEAD, or a POST of the body as
`application/jose+json`, and fills the `acme::Response` with the status, `Location`,
`Replay-Nonce`, `Retry-After` in seconds, and the body, up to 1 MB. The session keeps
its connection to the CA between requests. A response to a HEAD has no body, and one
cut by a close without TLS's `close_notify` fails, as the client reads them. A failed
request leaves `run` with the step and the reason in words, such as
`connect ECONNREFUSED` or `resolve ENOENT (no such name)`. goose-http's `connect`
resolves a directory's host name, such as Let's Encrypt's, with the system's resolver;
the time limit doesn't bound the lookup.

A program whose server isn't goose-http defines `exchange`, `wait`, and `now` on a
value of its own, over its own HTTPS client.

## The cache

`settings.cache` names a directory, or is empty for none. The files follow
rustls-acme's `DirCache`:

| File | Holds |
|---|---|
| `cached_account_<h>`, `h` = base64url(SHA-256(each contact, `\0`, then the directory URL)) | The account key, PKCS#8 DER |
| `cached_cert_<h>`, `h` = the same over the domains | The certificate's key as PKCS#8 PEM, a blank line, then the chain, leaf first |

With `settings.autocert`, they follow Go's `autocert.DirCache`, as Thruster keeps it:

| File | Holds |
|---|---|
| `acme_account+key` | The account key as PEM: PKCS#8 as the flow writes it, or SEC 1's `EC PRIVATE KEY` as autocert does |
| the first domain, such as `example.com` | The certificate's key as PEM, either kind, then the chain, leaf first, and nothing after it |

A domain that isn't a file name, one with a `/` or starting with `.`, fails.

The flow makes the directory 0700 and each file 0600, and narrows a directory
rustls-acme left with wider modes, touching only files named `cached_*`. It writes each
file with `write_file_atomic`, which can leave a `.tmp` file after a crash.

`acme::cached(settings)` returns the cached certificate and its renewal time without a
request, or empty when there is none or it can't be read: for a program to serve at
startup while it orders a new one. `acme::key_of(pem)` and `acme::chain_of(pem)` split
the file for `tls::server`, and `acme::validity(pem)` reads the first certificate's
dates.

## A program's loop

```goose
var renew_at = 0;
acme::run() {
    let pem, at = acme::cached(s);
    if pem.len > 0 { serve(acme::chain_of(pem), acme::key_of(pem)); renew_at = at; }
};
loop {
    if time() as i64 >= renew_at {
        let failed = acme::run() {
            var io = acme::socket(10000);
            defer acme::free(io);                            // on a failure too
            let pem, at = acme::certificate(io, challenges, s);
            serve(acme::chain_of(pem), acme::key_of(pem));   // new connections take it
            renew_at = at;
        };
        // Keep serving, and try again.
        if failed.len > 0 { renew_at = time() as i64 + max(3600, acme::retry_after); }
    }
    sleep_ms(60000);
}
```

The renewal time is two thirds into the certificate's validity, so a failure leaves a
third of it, 30 days of a 90-day certificate, for retries.

## A goose-http server: acme.serve

The module `acme.serve` is that loop for a goose-http server, on a lane of its own,
with each worker's TLS choosing its context at the ClientHello
([decisions](decisions.md#serving-acmeserve)):

```goose
thread_fn worker(cfg: http::Config, service: acme::Service) {
    var server = acme::tls_server(service);
    http::exit_on_error(http::serve_epoll(cfg, fresh, server) { ev, st, out => ... });
    acme::release(server);
}

var plan = acme::Plan { workers: 4, .. };
plan.directory.append(acme::LETS_ENCRYPT);
plan.cache.append("/var/lib/app/acme");
var certificates: u8[>..] = [];
acme::plan_certificate(certificates, ["example.com"]);
acme::plan_certificate(certificates, ["www.example.com"]);
let service, err = acme::serve(plan, certificates);
var cfg = http::Config { port: 443, tls: true, workers: 4, .. };
http::run(cfg, service, worker);
```

| Call | Does |
|---|---|
| `Plan { directory, contacts, cache, autocert, eab_kid, eab_key, ca, protocols, workers, disable_http_challenge, disable_tlsalpn_challenge }` | `Settings` as flat text, for the lane's thread: contacts one a line; `ca`, PEM, trusted for the directory in place of OpenSSL's store; `protocols`, ALPN names separated by commas, `h2,http/1.1` when empty; `workers`, how many threads join the lane, which must be set; the two flags as in `Settings` |
| `plan_certificate(certificates, names)` | Adds to the text a line for one certificate for `names`, lowercased and separated by spaces |
| `serve(p, certificates) -> Service, error` | Makes the context every connection is accepted from, `Service.base`, and starts the lane; `error` is empty, or why it can't |
| `tls_server(service)` | In a worker, before its loop: joins the lane, and gives an `http::TlsServerOf<acme::Chooser>` that serves the lane's certificates alone |
| `release(server)` | Leaves the lane and frees the server, once the loop has returned |
| `join(service, with_tls)` | In a worker, before its loop, in place of `tls_server`: joins the lane, with TLS for one that calls `choose`, or without it for one that only calls `answer` |
| `choose(conn) -> bool` | In the program's own `http::tls_hello`: moves `conn` to the lane's context for its SNI name, and returns false, leaving it where it is, when there's none |
| `answer(req, out) -> bool` | In a joined worker's handler at `REQUEST`, before its own routes: answers a request for an open HTTP-01 challenge, and returns false, writing nothing, for any other |
| `leave()` | Leaves the lane, and frees what it sent, once the loop has returned |
| `stop(service)` | Stops the lane once the workers have returned |
| `placeholder() -> tls::Context, error` | What `serve` makes `Service.base` with, for a program that runs without the lane when all its certificates are its own |

The lane serves each cached certificate that hasn't expired at once, then orders each
one that is due, its renewal time past or none cached, and sleeps until the next. It
orders nothing until `plan.workers` workers have joined, since the CA's check may reach
any of them, and says so on stderr when that takes 10 seconds. It logs each certificate
it serves, a new account, and each failure, to stderr, and tries a failed order again
after a minute, or after `acme::retry_after` if that is longer, doubling to an hour. For
each order it mails every worker with TLS the challenge's context while the CA checks it,
and then the certificate's; a worker that joins later gets every certificate held, and
one whose mailbox was full gets them all again once it has room. A connection moves
to the context for its SNI name, lowercased and without a final dot: a challenge while
one lasts for a client that offers `acme-tls/1`, the certificate otherwise. One whose
name has neither stays on the placeholder context, which offers only `acme-tls/1`, so a
client that asks for h2 or HTTP/1.1 is refused. One that sends no ALPN completes its
handshake with the placeholder, which is self-signed.

For HTTP-01, the lane mails each worker a challenge's key authorization as it starts and
its token as it ends, and logs how many workers miss either, their mailboxes full. A
handler gives each request to `acme::answer` first, which takes the lane's mail: a `GET`
or `HEAD` of `/.well-known/acme-challenge/<token>`, for a token whose challenge is open,
gets 200 with the key authorization as `application/octet-stream`. Every other request is
the program's, one for an unknown token included. A worker holds 4 open challenges, and
drops the oldest for a fifth. A server that doesn't call `acme::answer` sets
`plan.disable_http_challenge`.

Port 80 can be a listener of the workers', beside their TLS port, or a thread's of its
own, which joins without TLS and counts in `plan.workers`:

```goose
thread_fn plain(cfg: http::Config, service: acme::Service) {
    acme::join(service, false);
    let e = http::serve_epoll(cfg, false) { ev, st, out =>
        if ev.kind == http::REQUEST && !acme::answer(ev.req, out) { ... }
    };
    acme::leave();
    http::report(e);
}
```

### Certificates of the program's own beside the lane's

A program with contexts of its own gives `http::tls_server` a chooser of its own, which
also decides what a name that's neither's gets:

```goose
struct Beside { own: tls::Context }

fn http::tls_hello(c: Beside&, conn: tls::Conn) {
    if tls::server_name(conn) == "own.example.com" { tls::use_context(conn, c.own); }
    else { acme::choose(conn); }
}

thread_fn worker(cfg: http::Config, service: acme::Service, own: tls::Context) {
    acme::join(service, true);
    var server = http::tls_server(service.base, Beside { own: own });
    let e = http::serve_epoll(cfg, fresh, server) { ev, st, out => ... };
    acme::leave();
    http::release(server);
    http::report(e);
}
```

`test/live/serve_beside.goose` is a whole program with both.
