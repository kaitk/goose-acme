# Development

The package is Goose with a few lines of C, `shim/mode.c`, which `goose build`
compiles. It imports goose-tls, whose C needs OpenSSL 3.0 or later, and goose-hash, whose
C `goose build` compiles too. The tests and the Pebble run have passed on macOS on arm64
(2026-10-22) and on Linux x86_64 (2026-12-26); they haven't run on Windows yet.

## Toolchain

Use the Goose pin in [README.md](../README.md#pins). The scripts also need:

| Tool | Requirement | Purpose |
|---|---|---|
| C compiler | clang or gcc; on Windows, MSVC or `clang-cl` | `goose build` of the shims and each test |
| OpenSSL | 3.0 or later, with headers: the system's on Linux, Homebrew's `openssl@3` on macOS ([goose-tls's setup](https://github.com/kaitk/goose-tls/blob/main/docs/development.md#openssl)) | goose-tls |
| git | on `PATH` | `goose build` fetches goose-tls, goose-hash, and goose-http at their pins |
| Python | 3, with its standard library | `test/run_tests.py` and `scripts/challenge.py` |
| POSIX shell, curl, shasum or sha256sum | on `PATH`; Git Bash on Windows | `scripts/goose.sh`, `scripts/test.sh`, and `scripts/pebble.sh` |
| Go | one that builds Pebble `v2.8.0`; Go 1.27.2 did (2026-10-22) | `scripts/pebble.sh` only, to build Pebble |

## Set up the Goose compiler

The scripts use the Goose release pinned in `scripts/goose.sh` (`v2026.6`) unless told
otherwise. The first script that needs the compiler downloads the release's archive for
the platform from [the releases page](https://github.com/aardappel/goose/releases),
checks its SHA-256, and unpacks it into `build/goose-v2026.6-<platform>/`. Run
`scripts/goose.sh` to fetch it and print the compiler's path. Linux on arm64 has no
release archive, so there the script builds the release's tag from source.

`GOOSE` names another compiler binary, and `GOOSE_COMMIT` a full 40-hex commit of
`aardappel/goose`, which the scripts clone into `build/goose-<commit>/` and build with
CMake. Use them only for a Goose fix not yet released.

`acme.build` excludes `build/`, because Goose collects a package's symbol table from
every `.goose` file under its root, and the release's `stdlib/` is there.

## Test

`scripts/test.sh` first runs `goose format --check`, which lists the files not in the
standard layout; `goose format .` rewrites them. It names each top-level `.goose` file
and directory but `build/`: `goose format` skips a directory only if it holds a
`CMakeCache.txt` or its name starts with a dot, so given the root it walks into the
compiler `scripts/goose.sh` downloads into `build/`, whose packages aren't in the
layout, and fails in a fresh clone (2026-12-26). `goose format .` has the same trap.

`git config blame.ignoreRevsFile .git-blame-ignore-revs` makes local `git blame` skip the
formatting commit; GitHub reads the file by itself.

`scripts/test.sh` runs every test that needs no CA, and stops at the first step that
fails:

1. `goose check` of `acme.goose`, and of the programs in `test/live/`, which check
   `socket.goose` and `serve.goose` with goose-http.
2. `test/run_tests.py`: the tests under `test/<area>/`, each built with `goose build`
   at `-O0` and `-O2` and run, its output checked against `test/expected/<name>.out`.

```sh
scripts/test.sh
python3 test/run_tests.py flow             # one area
python3 test/run_tests.py --bless order    # rewrite test/expected/order.out
```

The areas:

- `test/jws/`: base64url, the JWK and its thumbprint, a key authorization and its
  digest, which tokens are base64url, and a signed request's protected header with a
  JWK and with an account URL.
- `test/der/`: certificate dates in UTCTime and GeneralizedTime, from certificates
  made with `openssl req -x509` (`test/data/utc.pem` and `generalized.pem`), and PEM.
- `test/cache/`: the cache's file names against rustls-acme's, and its modes.
- `test/flow/`: the whole flow against a CA the program fakes (`test/fake/fake.goose`):
  issuance for two names, the cache, renewal with the cached account (`order`); refused
  nonces, an invalid challenge, a refused order, an unreachable CA, and a cached file
  that can't be read (`failures`); a cache rustls-acme wrote, its account key made
  by ring (`rustls`, below); and a cache Go's autocert wrote, renewed and rewritten in
  its layout, and an account bound with EAB, and the binding's failures (`autocert`,
  below); HTTP-01 first and the fallback to TLS-ALPN-01, when the CA finds HTTP-01
  invalid or doesn't offer it, and either or both turned off (`fallback`); and HTTP-01 for
  two names, the key authorization checked against the
  account's thumbprint, an invalid challenge, and hostile tokens: a path that climbs
  out, a slash, a dot, padding, escapes, control bytes, and one past 256 bytes
  (`http01`).
- `test/serve/`: `acme::choose` in one thread, called from a program's own chooser beside
  its own certificate, and fed the lane's mail: a name's certificate with h2, a renewal
  while an open connection keeps the old one, a challenge while it lasts, refusals, 40
  names that don't fit the worker's box at once, and a worker without TLS (`chooser`);
  `acme::answer` for HTTP-01: the key authorization while its challenge lasts, other
  paths, other methods, and unknown, hostile, or escaped tokens left to the program, and
  the oldest of five open challenges dropped (`answer`); and the waits after failures
  (`retry`).
- `test/socket/`: a program that imports `acme.socket` and calls nothing that can fail,
  which must build ([findings](goose-findings.md)).
- `test/compile/`: `// error:` fixtures, programs that must not compile:
  `acme::certificate` outside `acme::run`.

`test/run_tests.py` skips `test/live/`.

### rustls-acme's files

`test/data/rustls-acme-account.der` is an account key from ring 0.17's
`EcdsaKeyPair::generate_pkcs8`, which rustls-acme 0.15 calls for an account.
`test/data/rustls-acme-cert.pem` is another such key as PEM, a blank line, and a
certificate for it from `openssl req -x509`, valid until 2049: the layout rustls-acme
writes. On 2026-10-22, ring 0.17.14's `EcdsaKeyPair::from_pkcs8` also read both keys
the Pebble run cached, so a cache can move back to rustls-acme.

### autocert's files

`test/data/autocert/` holds `acme_account+key` and `example.test` as Go's
`golang.org/x/crypto/acme/autocert` v0.58.0 writes them, through its `DirCache`: each
key as SEC 1's `EC PRIVATE KEY`, and for `example.test` a self-signed certificate from
`x509.CreateCertificate`, valid until 2049. On 2026-11-03, an `autocert.Manager` over
the cache that `test/live/serve.goose` left, with no CA it could reach, served the
renewed `acme.test` from it, and Go's `x509.ParsePKCS8PrivateKey` read the account key,
so a cache can move back to Thruster or another autocert server.

## Pebble

`scripts/pebble.sh` runs the programs in `test/live/` against
[Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test CA, on this
machine, and checks each one's output against `test/expected/<name>.out`:

```sh
scripts/pebble.sh
scripts/pebble.sh --record    # write test/expected/pebble.out, serve.out, serve_beside.out
```

The first run builds Pebble and `pebble-challtestsrv` at the version the script names
(`v2.8.0`) with `go install` into `build/pebble/bin/`. Pebble's own TLS certificate and
its CA, which the program trusts, come from Pebble's module in Go's module cache. The
script starts:

- `pebble-challtestsrv` as Pebble's DNS on `127.0.0.1:8053`, answering every name with
  `127.0.0.1`, with its own challenge servers off;
- `scripts/challenge.py`, which answers TLS-ALPN-01 on `127.0.0.1:5001` with the
  certificate and key the program writes for each name while its challenge is live;
- Pebble on `127.0.0.1:14000`, its certificates lasting 30 seconds, with
  `PEBBLE_VA_NOSLEEP=1` and `PEBBLE_WFE_NONCEREJECT=0`, so the run neither waits nor
  meets a random `badNonce`.

`test/live/pebble.goose` gets a certificate for `acme.test` and `www.acme.test`, trying
HTTP-01 first, which nothing answers, and falling back to TLS-ALPN-01, gets
it again from the cache, waits for its renewal time, about 20 seconds, and renews it
with the cached account.

Then the script stops `scripts/challenge.py`, and starts Pebble again requiring
external account binding with the key it names. `test/live/serve.goose` serves HTTPS
on `127.0.0.1:5001` with `acme.serve`, two workers answering TLS-ALPN-01 themselves once
HTTP-01 has failed, for a certificate each for `acme.test` and `www.acme.test`, its
account bound with EAB and its cache in autocert's layout. A client checks each name's
certificate, h2 and HTTP/1.1 by ALPN, a refused name, and a request; then the program
waits, up to 40 seconds, for a new connection to get the renewed certificate.

Against the same Pebble, `test/live/serve_beside.goose` serves TLS on `127.0.0.1:5003`
with `acme.serve` and a certificate of its own for `own.test` beside the lane's. A thread
without TLS joins the lane and answers HTTP-01 through `acme::answer` on
`127.0.0.1:5002`, where Pebble validates it, for one certificate for `acme.test` and
`www.acme.test`. A client checks each name's certificate, a plain request, and a token with
no challenge; then the program waits, up to 40 seconds, for the renewed certificate.

Logs and the caches are in `build/pebble/run/`. The ports must be free.

## Move the pin

Move a pin in its own commit, with `scripts/test.sh` and `scripts/pebble.sh` passing:
the Goose release in `scripts/goose.sh`, goose-tls and goose-hash in every file that
imports them, and goose-http in `socket.goose`, `serve.goose`, the programs that import
either, and the docs.
