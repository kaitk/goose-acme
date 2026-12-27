# Decisions

Each decision is dated, with its reason and what it rejected. A change that contradicts
one records the new decision here, saying which it replaces, and updates
[architecture](architecture.md) in the same commit.

## Scope

- **A package of its own (2026-10-19).** ACME needs HTTPS requests and JSON, so it
  can't live in goose-tls, which goose-http's TLS depends on. Other Goose servers can use
  it without goose-http, and it moves with Let's Encrypt's API on its own schedule
  (goose-rest's task 049). It is named goose-acme, namespace `acme` (2026-10-22).
- **TLS-ALPN-01 only (2026-10-19).** Replaced by the next decision. The server answers
  the challenge on the port it already serves, 443, so no second listener or DNS
  provider is needed. Left out, as in rustls-acme's use in snowtime-native: HTTP-01,
  DNS-01, and wildcard certificates, which only DNS-01 can issue.
- **HTTP-01 as well, both on, falling back from one to the other (2026-12-26).** This
  replaces "TLS-ALPN-01 only". A server behind a proxy that ends TLS, such as Cloudflare
  in front of Waddle, never sees the CA's TLS-ALPN-01 handshake, but the proxy passes port
  80's requests on, so HTTP-01 reaches it. Caddy, which Waddle replaces, enables both and
  tries the other in a new order when one fails, so nobody has to know which one can pass;
  goose-acme does the same. So does Go's autocert, once its `HTTPHandler` is on port 80.
  rustls-acme and lego use one type for a name and don't try another. Only a challenge the
  CA finds invalid, or doesn't offer, leads to the other type. The settings
  `disable_http_challenge` and `disable_tlsalpn_challenge` have Caddy's names.
  Rejected: a setting that names the one type to use, which a config would have to get
  right for each deployment. Still left out: DNS-01, and so wildcard certificates.
- **HTTP-01 first, always (2026-12-27).** This replaces trying the type that last worked
  first, TLS-ALPN-01 after a start. That was one value for the whole thread, which one
  name's failure could flip for the others, and behind a proxy that ends TLS each start
  spent one of the few failed validations the CA allows. HTTP-01 passes such a proxy, and
  a server on the internet directly answers port 80 too, to redirect. Trade-off: a server
  with no port 80 fails one validation an order unless it sets `disable_http_challenge`.
- **One pair of hooks, with a tagged `Challenge` (2026-12-26).** `challenge_start` and
  `challenge_end` take an `acme::Challenge`, `TlsAlpn01` or `Http01`. Goose has no optional
  overloads, so a pair for each type would have every program define both, one of them doing
  nothing. This breaks programs that call `acme::certificate` with a challenges value of
  their own; those on `acme.serve` define no hooks. A token that isn't base64url fails the
  order, since it becomes a path the program serves.

## The flow

- **No network I/O: a blocking flow over the program's values (2026-10-22).** The
  flow calls overloads on two values the program passes: `io` carries each HTTPS
  request and gives the time and the waits, and `challenges` serves each challenge
  certificate. Each call blocks, so the flow runs on a thread that may block, such as a
  goose-rest lane. This replaces task 049's proposal, a state that hands the program
  each request and takes its response. A certificate is renewed every two months, so
  nothing gains from interleaving its dozen requests with other work on a loop, and the
  state machine would carry every URL and nonce of the flow in fixed-size fields between
  steps. Trade-off: a program on an event loop runs the flow on another thread.
- **HTTPS in the package, over a byte transport (2026-10-22).** Replaced by the next
  decision. `acme::https` writes the HTTP/1.1 request, runs goose-tls's client
  connection, and reads the response, over four overloads that open, send, receive, and
  close a connection. A transport then needs no HTTP or TLS of its own; `acme.socket` is
  twenty lines over goose-http's blocking socket. Each request opens a connection and
  sends `Connection: close`. Rejected: keep-alive, which saves a handshake per request
  on a flow that runs every two months.
- **HTTPS is goose-http's `http.client` (2026-10-22).** This replaces HTTPS in the
  package. `acme.socket`'s `exchange` makes each request with goose-http's client,
  which writes it, runs goose-tls's client TLS, and reads the response, so goose-acme
  has no HTTP of its own, and its `acme::https`, the four transport overloads, and
  `https.goose` are gone. The client came from the same code, which goose-rest needed
  as well; one copy in goose-http now serves both. The core still does no network
  I/O: another server's program carries `exchange` with its own client. The session
  keeps its connection between requests, which the client does for every program;
  a flow that runs every two months gains little from it, and loses nothing. Rejected:
  keeping `acme::https` for a transport that isn't goose-http's, which no program
  uses.
- **Errors through `acme::run` and `acme::fail` (2026-10-22),** as goose-tls's and
  goose-sqlite's calls leave their `run`. The flow is a dozen requests deep, and each can
  fail. A function that calls `fail` has a generic parameter, so it is compiled only
  where a caller inside `run` calls it ([findings](goose-findings.md)).
- **A challenge is served only while its authorization is checked (2026-10-22).**
  `authorize` calls `challenge_end` after polling, whether the poll succeeded or not, by
  catching the failure with a nested `run` and failing again after. A failed flow leaves
  nothing for the program to clean up.
- **Retries (2026-10-22).** A `badNonce` answer is retried with the nonce it carries,
  up to three tries a request (RFC 8555, section 6.5). A status is polled up to 30 times,
  waiting the CA's `Retry-After`, capped at 60 seconds, or 2 seconds without one. A
  failed flow isn't retried: the program keeps serving what it has and calls again
  later, at a pace it chooses.
- **Fresh keys per order and per challenge (2026-10-22).** The certificate's key is new
  for each order and each challenge certificate's key new for each challenge, as
  rustls-acme does. The account key is made once and cached.
- **External account binding (2026-11-03),** for CAs that require it, such as ZeroSSL
  and Google's: `Settings.eab_kid` and `eab_key`, the key in base64url as the CA gives
  it, add RFC 8555's `externalAccountBinding`, an HS256 JWS of the account's JWK, to
  `newAccount`. Thruster takes the same two settings (`EAB_KID`, `EAB_HMAC_KEY`). Pebble
  checks the binding in the live run.

## Serving: acme.serve

- **A lane that sets certificates in the program's `tls::Table` (2026-12-27).** This
  replaces a chooser in each worker, fed by the lane's mail (2026-11-03). The lane, a
  thread of its own, runs the flow over `acme.socket`, and sets each certificate, and each
  TLS-ALPN-01 challenge while the CA checks it, in one table that every worker chooses
  from. A challenge is in place for all workers before the CA is told, so the lane doesn't
  wait for workers to join or count them, no mailbox can be full, and the workers need
  nothing of `acme.serve`'s. The program can set certificates of its own in the same table.
  The cost: a lock in goose-tls, taken once a handshake.
- **One certificate a name, each on its own (2026-12-27).** This replaces a plan whose
  lines could name several. A name whose DNS is wrong then can't fail another's order, as
  in autocert and Caddy. The names still share one lane, and so wait for each other's
  tries: a try ends within 180 seconds, and the names that failed the fewest times go
  first. Rejected: a thread a name, which would make many orders at once on one account
  for a renewal that has weeks. `acme::certificate` still takes several names. The lane
  orders at once, rather than at a name's first hello as autocert does, so no visitor
  waits on an order.
- **`Plan` has only what a server on `acme.serve` sets (2026-12-27).** Contacts, autocert's
  layout, external account binding, and turning a challenge type off stay in `Settings`,
  for a program that calls `acme::certificate` in a loop of its own.
- **The open HTTP-01 challenge is in C, under a lock, and there is one (2026-12-27).** This
  replaces mail to each worker (2026-12-26). `acme::answer` can run on any thread, and
  Goose's globals are a thread's own, so `shim/lane.c` holds the key authorization. The
  lane answers one authorization at a time, so a table of tokens would never hold a second.
  Every request for that path takes the lock, for a comparison and a copy of at most 320
  bytes. The same object holds the lane's stop and its end, with a condition variable, so a
  stop wakes a wait at once.
- **A stop can fail, and then nothing is freed (2026-12-27).** `acme::stop(service, ms)`
  returns whether the lane has ended. The system's resolver can't be interrupted, so a stop
  that always waited could hold up the server's exit, and one that freed anyway would have
  the lane use freed memory. To end a request early, `acme.socket` drives goose-http's
  client in turns of 100 milliseconds and looks at the stop in between. Rejected: closing
  the socket from the stopping thread, whose descriptor could be another's by then.
  A hook on goose-http's `Session` that ends a wait would make those turns unnecessary.
- **A limit on a whole request, and on a whole order (2026-12-27).** This replaces a limit
  on each wait, which a CA that sends a byte at a time never reaches.
- **The cached certificates are set before `serve` returns (2026-12-27),** so a restart
  serves them from its first handshake, and with the CA down. An unusable file costs a log
  line and an order, never the start; only a cache that can't be written does, since each
  restart would then order again and soon meet the CA's limit.
- **A refused challenge waits longer (2026-12-27).** Let's Encrypt allows 5 failed
  validations of a name, and one more every 12 minutes, and an order that falls back can
  cost two. So once the CA was asked to check a challenge and didn't find it valid, the wait
  starts at 6 minutes. An error's `Retry-After` is waited out, up to a day. Any other
  failure starts at a minute. The waits double to an hour. The cost: after fixing its DNS
  or firewall, an operator restarts the server or waits. Failures aren't kept over a
  restart, so a server that restarts in a loop can use up the CA's limit.
- **A token that isn't the open one's is the program's (2026-12-27).** `acme::answer`
  returns false for it, so a server that redirects port 80 treats it as any other path.

## The cache

- **rustls-acme's layout is the cache's only format (2026-10-22).** File names hash
  the contacts or domains with the directory URL, the account file holds the key as
  PKCS#8 DER, and the certificate file holds the key's PEM, a blank line, and the chain.
  A server that moves from rustls-acme, as snowtime-native's edge would, keeps its
  account and certificates with no setting, and the directory URL in the name keeps
  staging and production apart. Rejected: a format of the package's own with an option
  to read rustls-acme's, which needs a second format and a flag for no gain.
- **autocert's layout as well, with `Settings.autocert` (2026-11-03).** This replaces
  "rustls-acme's layout is the cache's only format": rustls-acme's stays the default,
  and `autocert` keeps the cache as Go's `autocert.DirCache` does, which Thruster, and so
  every Rails app it fronts, writes: `acme_account+key` holding the account key as PEM,
  and a file named after the domain holding the key's PEM and the chain. A server that
  replaces one of those, such as the Goose port of Campfire, keeps the account and the
  certificates, and a cache it writes moves back. autocert keeps one certificate a
  domain, so the file is named after the first, and one account for the directory
  whatever the CA. Keys are read as PKCS#8 or SEC 1, and written as PKCS#8, which
  autocert reads. Rejected: converting autocert's files into rustls-acme's on the
  program's side, which would leave a cache the old server can't read.
- **Renewal two thirds into the validity (2026-10-22),** as rustls-acme renews: day 60
  of a 90-day certificate, and day 4 of Let's Encrypt's 6-day ones.
- **The certificate's dates from a DER walk (2026-10-22).** `acme::validity` reads the
  leaf's `notBefore` and `notAfter` with a walk of five DER elements. goose-tls has no
  call for them, and adding one would change goose-tls while its task 007 rewrites the
  server. Rejected: renewing from the time of issue, which a cached certificate from
  rustls-acme doesn't record.
- **File modes in C, for now (2026-10-22).** Goose's `os` module can't set a mode, so
  `shim/mode.c` makes the directory 0700 and each file 0600 with `chmod`. This replaces
  "Goose with no C" for that purpose only, until `os` can set a mode
  ([findings](goose-findings.md)). On Windows the shim does nothing, and the directory's
  ACL is the operator's. The files are written with `write_file_atomic`, so a crash
  leaves the old file or the new one.
