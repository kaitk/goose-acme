#!/bin/sh
# Runs the programs in test/live/ against Pebble, Let's Encrypt's test CA, on
# this machine: Pebble on 127.0.0.1:14000, and pebble-challtestsrv as its DNS
# on 127.0.0.1:8053, answering every name but bad.test with 127.0.0.1. Pebble
# validates TLS-ALPN-01 on 127.0.0.1:5001 and HTTP-01 on 127.0.0.1:5002. The
# run takes about two minutes.
#
# - test/live/pebble.goose, with scripts/challenge.py answering TLS-ALPN-01
#   on port 5001 from the files the program writes, after HTTP-01, which
#   nothing answers, fails; its account is bound with the key below, which this
#   Pebble requires, and its certificates last 30 seconds.
# - test/live/serve.goose, acme.serve with TLS-ALPN-01, which renews the
#   certificates of two names, of 30 seconds too, while it serves.
# - test/live/serve_http.goose, acme.serve with HTTP-01 beside a name whose
#   orders fail; and again with Pebble stopped, from its cache.
# - test/live/leave.goose, stopped during an order; and 30 times, returning
#   from main while the lane still works, which must not crash.
#
# Each program's output must be test/expected/<name>.out.
#
# The first run builds Pebble and pebble-challtestsrv at the version below with
# Go into build/pebble/bin/; Pebble's own TLS certificate comes from its module
# in Go's module cache.
#
#   scripts/pebble.sh            run, and compare with test/expected/
#   scripts/pebble.sh --record   run, and write test/expected/
#
# GOOSE or GOOSE_COMMIT names the compiler (scripts/goose.sh).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/goose.sh"
goose=$GOOSE

pebble_version=v2.8.0
work=$root/build/pebble
bin=$work/bin
record=
[ "${1:-}" = --record ] && record=1
eab_kid=kid-1
eab_key=zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W

command -v go >/dev/null || { echo "scripts/pebble.sh needs Go, to build Pebble (https://go.dev/dl/)" >&2; exit 1; }
for tool in pebble pebble-challtestsrv; do
    if [ ! -x "$bin/$tool" ]; then
        echo "building $tool $pebble_version into $bin" >&2
        GOBIN=$bin go install "github.com/letsencrypt/pebble/v2/cmd/$tool@$pebble_version"
    fi
done
src=$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@$pebble_version
[ -f "$src/test/certs/pebble.minica.pem" ] ||
    GOFLAGS=-mod=mod go mod download "github.com/letsencrypt/pebble/v2@$pebble_version"

rm -rf "$work/run"
mkdir -p "$work/run/challenges"

export PEBBLE_DIRECTORY=https://localhost:14000/dir PEBBLE_ROOTS=https://localhost:15000/roots/0
export PEBBLE_CA="$src/test/certs/pebble.minica.pem"

pids=
cleanup() {
    for p in $pids; do kill "$p" 2>/dev/null || :; done
}
trap cleanup EXIT INT TERM

"$bin/pebble-challtestsrv" -dns01 127.0.0.1:8053 -defaultIPv4 127.0.0.1 -defaultIPv6 "" \
    -http01 "" -https01 "" -tlsalpn01 "" -doh "" -management 127.0.0.1:8055 \
    >"$work/run/challtestsrv.log" 2>&1 &
pids="$pids $!"
curl -sf --retry 25 --retry-delay 1 --retry-connrefused -d '{"host":"bad.test"}' http://127.0.0.1:8055/set-servfail

# Starts Pebble with external account binding required or not ("true" or
# "false") and certificates that last $2 seconds, and waits for its directory.
pebble=
start_pebble() {
    cat >"$work/run/config.json" <<EOF
{
  "pebble": {
    "listenAddress": "127.0.0.1:14000",
    "managementListenAddress": "127.0.0.1:15000",
    "certificate": "$src/test/certs/localhost/cert.pem",
    "privateKey": "$src/test/certs/localhost/key.pem",
    "httpPort": 5002,
    "tlsPort": 5001,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": $1,
    "externalAccountMACKeys": { "$eab_kid": "$eab_key" },
    "profiles": {
      "default": { "description": "the test's", "validityPeriod": $2 }
    }
  }
}
EOF
    # Without its habit of reusing a valid authorization half the time, which
    # leaves a renewal without a challenge.
    PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 PEBBLE_AUTHZREUSE=0 \
        "$bin/pebble" -config "$work/run/config.json" -dnsserver 127.0.0.1:8053 \
        >>"$work/run/pebble.log" 2>&1 &
    pebble=$!
    pids="$pids $pebble"
    for i in $(seq 50); do
        curl -sf --cacert "$PEBBLE_CA" "$PEBBLE_DIRECTORY" >/dev/null && return 0
        sleep 0.2
    done
    echo "Pebble didn't start; see $work/run/pebble.log" >&2
    exit 1
}

stop() {
    kill "$1" 2>/dev/null || :
    wait "$1" 2>/dev/null || :
}

build_live() {
    "$goose" build -o "$work/run/$1" "$root/test/live/$1.goose" >"$work/run/$1.build.log" 2>&1 ||
        { cat "$work/run/$1.build.log" >&2; exit 1; }
}

# Runs test/live/$1.goose, built, as run $2, with the environment that
# follows, and checks its output, or records it when the run has its name.
run_live() {
    name=$1
    as=$2
    shift 2
    echo "== $as"
    status=0
    env "$@" "$work/run/$name" >"$work/run/$as.out" 2>"$work/run/$as.err" || status=$?
    [ "$status" = 0 ] || { cat "$work/run/$as.out"; echo "$as failed ($status); logs in $work/run" >&2; exit 1; }
    if [ -n "$record" ] && [ "$name" = "$as" ]; then
        cp "$work/run/$as.out" "$root/test/expected/$name.out"
        echo "wrote test/expected/$name.out"
    elif ! diff -u "$root/test/expected/$name.out" "$work/run/$as.out"; then
        echo "$as's output differs from test/expected/$name.out" >&2
        exit 1
    fi
}

# Fails unless run $1 logged a line with $2.
logged() {
    grep -qF -- "$2" "$work/run/$1.err" || { echo "$1 didn't log: $2" >&2; cat "$work/run/$1.err" >&2; exit 1; }
}

for name in pebble serve serve_http leave; do build_live "$name"; done

start_pebble true 30
python3 "$root/scripts/challenge.py" "$work/run/challenges" 5001 >"$work/run/challenge.log" 2>&1 &
challenge=$!
pids="$pids $challenge"
run_live pebble pebble ACME_CACHE="$work/run/cache" CHALLENGE_DIR="$work/run/challenges" \
    EAB_KID="$eab_kid" EAB_KEY="$eab_key"
stop "$challenge"
stop "$pebble"

start_pebble false 30
run_live serve serve ACME_CACHE="$work/run/serve-cache"
logged serve "made an account at $PEBBLE_DIRECTORY, which agrees to its terms of service: data:"
stop "$pebble"

start_pebble false 3600
run_live serve_http serve_http ACME_CACHE="$work/run/http-cache"
logged serve_http "bad.test: trying again in 360 s: "
stop "$pebble"
run_live serve_http restart ACME_CACHE="$work/run/http-cache" RESTART=1
logged restart "acme.test: certificate cached"
logged restart "bad.test: trying again in 60 s: "

start_pebble false 3600
run_live leave leave ACME_CACHE="$work/run/leave-cache" STOP_MS=5000 AFTER_MS=1000
# The lane makes keys and contexts in its first tens of milliseconds.
echo "== leave, 30 times without waiting"
for i in $(seq 30); do
    ACME_CACHE="$work/run/leave-cache-$i" STOP_MS=0 AFTER_MS=$((i * 3 - 3)) \
        "$work/run/leave" >"$work/run/leave-$i.out" 2>&1 ||
        { cat "$work/run/leave-$i.out"; echo "leave crashed in run $i" >&2; exit 1; }
done
echo "== pebble: passed"
