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

- **A lane, and a chooser per worker fed by mail (2026-11-03).** The module
  `acme.serve` is the glue task 001 and Plod's task 049 left to the program. A lane
  thread runs the flow for each certificate in the plan over `acme.socket`, and mails
  every worker each context it makes: a certificate's, as it's issued or renewed, and a
  challenge's while the CA checks it. Each worker's chooser has a mailbox of its own,
  whose address it mails the lane as it starts, and takes the mail at the next
  ClientHello, so no worker's loop changes, and new connections get a renewed
  certificate while open ones keep theirs. A context crosses as a reference of the
  worker's own (`tls::share`), which the chooser frees when another replaces it.
  Rejected: files the chooser reads at each hello, as Plod's first run by hand did,
  which costs a read per handshake.
- **One certificate per line of the plan, chosen by SNI (2026-11-03).** autocert gets
  one certificate a name, and a plan can ask for that or for one certificate for several
  names. A name with no certificate yet, or a hello with no SNI or another name, keeps
  the context every connection is accepted from: a placeholder that offers only
  `acme-tls/1`, so a client asking for h2 or HTTP/1.1 is refused with
  `no_application_protocol`, as autocert refuses a name it has none for. The lane orders
  at once, rather than at a name's first hello as autocert does, so no visitor waits on
  an order. A failed order is tried again after a minute, doubling to an hour.
- **No order before every worker has joined (2026-12-27).** The CA's check can reach any
  worker, and one that joins while the lane waits on the CA would answer 404 or refuse the
  handshake, which costs a failed validation. So the lane waits as long as it takes,
  saying so after 10 seconds, and `serve` refuses a plan without `workers`. It waited 5
  seconds before, and not at all without `workers`. The cost: a program that names more
  workers than it starts gets no certificate.
- **A refused challenge waits longer (2026-12-27).** Let's Encrypt allows 5 failed
  validations of a name, and one more every 12 minutes, and an order that falls back can
  cost two. So after a refusal the wait starts at 6 minutes, which stays within that. A
  429's or 503's `Retry-After` is waited out, up to a day. The cost: after fixing its DNS
  or firewall, an operator restarts the server or waits those minutes. Any other failure
  still starts at a minute.
- **What the lane sent is in the worker thread's globals (2026-12-27).** This replaces a
  fixed-size chooser of up to 32 names, which `http::TlsServerOf` holds before its
  resizable slots. A global can grow, so a plan has no limit of names; its certificates
  are passed to `serve` as text of their own rather than in `Plan`'s 4,096 bytes. And
  `choose` and `answer` need no chooser, so a program can call them from its own
  `http::tls_hello`, beside certificates it holds itself, and from a thread with no TLS
  server, such as port 80's. The mailbox of a worker with TLS has room for every
  certificate twice, and a certificate that still finds it full is sent again, rather
  than dropped, once there's room. Trade-off: a thread joins one lane. Rejected: a list of
  the program's certificates in the plan, which would have the lane read and watch files
  for one program.
- **A token the worker doesn't know is the program's (2026-12-27).** `acme::answer`
  returns false for it, where it answered 404, so a server that redirects port 80 treats
  it as any other path.
- **HTTP-01 answers ride the worker's mail (2026-12-26).** The lane mails each worker a
  challenge's key authorization as it starts and its token as it ends, and
  `acme::answer`, which the worker's handler calls first, takes that mail and answers
  `/.well-known/acme-challenge/<token>` from it. The
  worker needs no second mailbox, and a request that isn't for that path costs one prefix
  comparison. The worker holds 4 open challenges, the oldest dropped past that, since the
  lane answers one authorization at a time: about 1.3 KB more a worker. A worker whose
  mailbox is full misses the message, which the lane logs: a start missed fails the
  challenge, which is tried again, and an end missed leaves a key authorization, which
  isn't secret, answered until others push it out. Rejected: a table of the lane's that
  the workers read, which would need a lock; and per-name entries in each `Choice`, 10 KB
  a worker.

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
