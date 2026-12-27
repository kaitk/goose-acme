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
on this thread: the `Retry-After` of the CA's error, at least 6 minutes once the CA was
asked to check a challenge and didn't find it valid, and 0 otherwise.

A type the program can't answer costs a failed attempt when it's tried, and Let's Encrypt
limits those for each name, so a program that can answer only one turns the other off
with `disable_http_challenge` or `disable_tlsalpn_challenge`.

`acme::account_made` is true once `certificate` has made a new account on this thread,
until the program clears it: an account accepts the CA's terms of service, whose URL is
`acme::terms`, or empty when the CA gives none.

An authorization for a name that isn't in `settings.domains` ends the order, so the
program serves no challenge for a name it didn't ask for.

## HTTPS through acme.socket

The module `acme.socket` defines all of `io`'s calls on `acme::Socket`, which holds a
session of goose-http's `http.client`
([its API](https://github.com/kaitk/goose-http/blob/main/docs/api.md#an-http-client)):
`acme::socket(ms)` trusts OpenSSL's store of certificate authorities, and
`acme::socket(ca, ms)` only `ca`'s certificates, for a test CA. A request ends within
`ms` milliseconds however slowly the CA sends: the lookup, the connection, the TLS
handshake, and the response together, with a third of it at most for each of the name's
addresses. `acme::limit(io, ms)` limits all that follows on `io`, waits included. Its `exchange` sends a GET, a HEAD, or a POST of the body as
`application/jose+json`, and fills the `acme::Response` with the status, `Location`,
`Replay-Nonce`, `Retry-After` in seconds, and the body, up to 1 MB. The session keeps
its connection to the CA between requests. A response to a HEAD has no body, and one
cut by a close without TLS's `close_notify` fails, as the client reads them. A failed
request leaves `run` with the step and the reason in words, such as
`connect ECONNREFUSED` or `resolve ENOENT (no such name)`. goose-http's `connect`
resolves a directory's host name, such as Let's Encrypt's, with the system's resolver,
within 5 seconds.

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

A domain that isn't a file name, one with a `/` or starting with `.`, fails. An account
key that can't be read is replaced by a new one, and so a new account.

The flow makes the directory, and those above it that are missing, sets its mode to 0700
and each file's to 0600, and narrows a directory rustls-acme left with wider modes,
touching only files named `cached_*`. It writes each file with `write_file_atomic`, which
can leave a `.tmp` file after a crash.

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
            var io = acme::socket(30000);
            defer acme::free(io);                            // on a failure too
            acme::limit(io, 180000);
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

The module `acme.serve` is that loop for a goose-http server, on a lane, a thread of its
own ([decisions](decisions.md#serving-acmeserve)). The program makes a `tls::Table`, the
lane sets each name's certificate in it, and each worker chooses from it at the
ClientHello:

```goose
struct Names { table: tls::Table }
fn http::tls_hello(n: Names&, conn: tls::Conn) -> bool { tls::choose(n.table, conn) }

thread_fn worker(cfg: http::Config, base: tls::Context, table: tls::Table) {
    var server = http::tls_server(base, Names { table: table });
    let e = http::serve_epoll(cfg, fresh, server) { ev, st, out => ... };
    http::release(server);
    http::report(e);
}

thread_fn plain(cfg: http::Config, service: acme::Service) {       // port 80
    let e = http::serve_epoll(cfg, false) { ev, st, out =>
        if ev.kind == http::REQUEST && !acme::answer(service, ev.req, out) { ... }
    };
    http::report(e);
}

let base, no_base = acme::placeholder();
let table = tls::table();
let service, why = acme::serve(acme::Plan { cache: "/var/lib/app/acme", .. },
                               ["example.com", "www.example.com"], table);
let port80 = thread_spawn(plain, http::Config { port: 80, workers: 1, .. }, service);
http::run(http::Config { port: 443, tls: true, workers: 4, .. }, base, table, worker);
thread_wait(port80);
if acme::stop(service, 5000) { tls::free(table); tls::free(base); }
```

| Call | Does |
|---|---|
| `Plan { directory, cache, ca, protocols }` | The CA's directory URL, Let's Encrypt's unless set; the cache's directory, which must be set; `ca`, PEM, trusted for the directory in place of OpenSSL's store; and the ALPN names each certificate's context offers, `h2` and `http/1.1` when empty, to which a server with HTTP/3 adds `h3` |
| `serve(p, names, table) -> Service, error` | Sets each name's cached certificate in `table`, then starts the lane. `error` is empty, or why it can't: names that `names_error` refuses, a cache directory that can't be written, or a bad directory URL, `ca`, or protocol. A CA that can't be reached is no reason |
| `names_error(names) -> error` | Why `serve` doesn't take `names`, or empty: each is a DNS name in lower case without a final dot, no wildcard and no address, and there once |
| `answer(service, req, out) -> bool` | In the handler of port 80, on any thread: answers a request for the open HTTP-01 challenge, and returns false, writing nothing, for any other |
| `stop(service, ms) -> bool` | Asks the lane to stop, and waits up to `ms` milliseconds. True once it has ended and what it used is freed; false while it's still busy |
| `placeholder() -> tls::Context, error` | The context to accept connections from, over TCP and QUIC, for a chooser to move each to its name's |

`serve` can run before port 443 or 80 listens, but the lane starts to order at once, and a
CA that finds no listener costs the name one of its few failed validations. So a program
listens first, or soon after.

### What the lane does

It keeps one certificate a name, in rustls-acme's layout without contacts, and takes one
name at a time. It orders each one that is due, with none cached or its renewal time past,
and sleeps until the next, an hour at most. Of several that are due, the one that failed
the fewest times in a row goes first, so a name that keeps failing doesn't hold the others
back. One name's try takes at most 180 seconds, both challenge types included, and a
request 30.

A cached certificate that can't be read, has expired, doesn't match its key, or is for
another name isn't used, and a new one is ordered. A failed renewal leaves the certificate
in use. After a failure the lane tries again after a minute, or after
`acme::retry_after` if that is longer, doubling to an hour. It doesn't remember failures
over a restart. When the CA's certificate can't be used, it waits a day. One that can't be
written to the cache is used all the same.

It logs to stderr each certificate it sets, each failure with its name, reason, and wait,
and a new account with the URL of the terms of service that it agrees to. What the CA
wrote is logged as printable ASCII, up to 1,000 bytes.

### Challenges

An order tries HTTP-01 first, then TLS-ALPN-01
([above](#which-challenge-an-order-uses)). Each challenge is served before the CA is
told of it, and until the CA has checked it:

- For HTTP-01, `acme::answer` gives a `GET` or `HEAD` of
  `/.well-known/acme-challenge/<token>` 200 with the key authorization, as
  `application/octet-stream`, when the token is exactly the open challenge's. One is open
  at a time. An unknown token is the program's request, like any other path.
- For TLS-ALPN-01, the table has the challenge's context for its name, which
  `tls::choose` gives a client that offers `acme-tls/1` and nobody else.

A name with no certificate, or a hello without SNI, gets none from `tls::choose`, and the
chooser refuses it with `unrecognized_name`. The placeholder offers only `acme-tls/1`, with
a self-signed certificate for `placeholder.invalid`.

### Stopping

A stop ends the lane's wait, or its request to the CA within about 100 milliseconds, and
no step of an order starts after it. Only the lookup of the CA's name can hold it up, for
5 seconds at most. After a stop that returned false, the program frees neither the table
nor what else the lane uses; it can call `stop` again, or return from `main`, which ends
the lane wherever it is. It calls `stop` once no thread calls `answer`.
