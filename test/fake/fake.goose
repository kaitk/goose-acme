// A CA faked in the program, for the flow's tests: an io whose exchange
// answers as an ACME server would, and a challenges value that records what it
// was asked to serve. The CA checks each JWS's nonce, URL, and key or account,
// and that a challenge is served when it is answered; it doesn't check
// signatures, which the live test against Pebble does. Each request is
// printed, for the test's golden file.
namespace fake;

import std;
import base64;
import json;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@bf2d6f471fd79b9391834226e51a39e3b308cf2d";
import acme from "../../";

let BASE = "https://ca.test";
let DIRECTORY = "https://ca.test/dir";

// What the program serves: for TLS-ALPN-01 the names, and for HTTP-01 the key
// authorizations, newline-separated.
struct Site { serving: u8[..512], answers: u8[..2048], started: i64 = 0, ended: i64 = 0 }

struct Ca {
    site: Site&,
    // Seconds added to the real time, which wait advances.
    clock: i64 = 0,
    // The last nonce issued; requests must carry it.
    nonce: i64 = 0,
    // Scenarios: refuse this many good nonces as bad; fail every challenge;
    // start with every authorization valid; refuse the order; give 2,000
    // bytes for each member of this name; give this token for every http-01
    // challenge, rather than one made from the name, when token_set.
    bad_nonces:     i64  = 0,
    fail_challenge: bool = false,
    // Fail only challenges of this type, or offer only this type: "http-01" or
    // "tls-alpn-01". answered is the type of the challenge last answered.
    fail_type:    u8[..16],
    offer_type:   u8[..16],
    answered:     u8[..16],
    authorized:   bool = false,
    refuse_order: bool = false,
    // Answer newOrder with 429 and this Retry-After; say "pending" for this
    // many polls of an order whose names are all valid.
    limited:   i64 = 0,
    order_lag: i64 = 0,
    long:      u8[..32],
    token:     u8[..512],
    token_set: bool = false,
    // Authorizations are for a name the order doesn't have.
    stray: bool = false,
    // The account: its JWK, and how many accounts were made.
    jwk:      u8[..256],
    accounts: i64 = 0,
    // External account binding: when eab_kid is set, a new account must be
    // bound to it with eab_key, the HMAC key's bytes.
    eab_kid: u8[..64],
    eab_key: u8[..64],
    // The order: its names, newline-separated; the names validated; the
    // names whose challenge failed; polls left before a challenge is valid.
    domains:    u8[..512],
    valid:      u8[..512],
    invalid:    u8[..512],
    processing: i64  = 0,
    finalized:  bool = false,
    cert:       u8[..8192],
}

fn ca(site: Site&) -> Ca { Ca { site: site, .. } }

fn has(list: const u8[:], name: const u8[:]) -> bool {
    var found = false;
    each_split(list, '\n') { if it == name { found = true; } };
    return found;
}

fn acme::challenge_start(site: fake::Site&, c: acme::Challenge) {
    match c {
        TlsAlpn01 t => {
            // goose-tls dates a certificate from an hour before it was made.
            let from, to, ok = acme::validity(t.certificate);
            let good = ok && to - from == 7 * 86400 + 3600 && starts_with(t.key, "-----BEGIN PRIVATE KEY-----");
            print("  serve ", t.name, if good { " (a 7-day certificate and its key)" } else { " (a malformed certificate): FAILED" });
            assert(good);
            site.serving.append(t.name);
            site.serving.push('\n');
        },
        Http01 h => {
            print("  serve ", h.name, " at /.well-known/acme-challenge/", h.token);
            site.answers.append(h.key_authorization);
            site.answers.push('\n');
        },
    }
    site.started++;
}

fn acme::challenge_end(site: fake::Site&, c: acme::Challenge) {
    match c {
        TlsAlpn01 t => {
            print("  stop ", t.name);
            var rest: u8[..512] = [];
            each_split(site.serving, '\n') { if it.len > 0 && it != t.name { rest.append(it); rest.push('\n'); } };
            site.serving.clear();
            site.serving.append(rest);
        },
        Http01 h => {
            print("  stop ", h.name, "'s ", h.token);
            var rest: u8[..2048] = [];
            each_split(site.answers, '\n') { if it.len > 0 && !starts_with(it, str(h.token, ".")) { rest.append(it); rest.push('\n'); } };
            site.answers.clear();
            site.answers.append(rest);
        },
    }
    site.ended++;
}

fn acme::wait(c: fake::Ca&, seconds: i64) {
    print("  wait ", seconds);
    c.clock += seconds;
}

fn acme::now(c: fake::Ca&) -> i64 { fake::now(c) }

fn now(c: Ca&) -> i64 { time() as i64 + c.clock }

fn unbase64url(s: const u8[:]) -> u8[>..], bool {
    var t: u8[>..] = [];
    for b in s { t.push(if b == '-' { '+' } else if b == '_' { '/' } else { b }); }
    while t.len % 4 != 0 { t.push('='); }
    var out: u8[>..] = [];
    let ok = base64::decode(out, t);
    return out, ok;
}

fn reply(c: Ca&, r: acme::Response&, status: i64, body: const u8[:]) {
    r.status = status;
    c.nonce++;
    format(r.nonce, "n", c.nonce);
    let member = str("\"", c.long, "\":\"");
    var rest = body;
    loop {
        let at = if c.long.len > 0 { find(rest, member) } else { -1 };
        guard at >= 0 else { break; }
        r.body.append(rest[..at + member.len]);
        push_n(r.body, 'x', 2000);
        rest = rest[at + member.len..];
    }
    r.body.append(rest);
}

fn problem(c: Ca&, r: acme::Response&, status: i64, kind: const u8[:], detail: const u8[:]) {
    reply(c, r, status, str("{\"type\":\"urn:ietf:params:acme:error:", kind, "\",\"detail\":\"", detail, "\"}"));
}

fn acme::exchange(c: fake::Ca&, method: const u8[:], url: const u8[:], body: const u8[:], r: acme::Response&) {
    fake::answer(c, method, url, body, r);
}

fn answer(c: Ca&, method: const u8[:], url: const u8[:], body: const u8[:], r: acme::Response&) {
    acme::reset(r);
    guard starts_with(url, BASE) else { acme::fail(str("fake: no such host in ", url)); }
    let path = url[BASE.len..];
    print("  ", method, " ", path);
    if method == "GET" && path == "/dir" {
        reply(c, r, 200, str("{\"newNonce\":\"", BASE, "/nonce\",\"newAccount\":\"", BASE,
                             "/account\",\"newOrder\":\"", BASE, "/order\",\"meta\":{\"termsOfService\":\"", BASE, "/terms\"}}"));
        return;
    }
    if method == "HEAD" && path == "/nonce" {
        reply(c, r, 200, "");
        return;
    }
    guard method == "POST" else { problem(c, r, 405, "malformed", "method"); return; }

    // The JWS: its protected header, and its payload.
    var doc:     json::Node[>..] = [];
    var decoded: u8[>..]         = [];
    let root, err = json::parse(body, doc, decoded);
    guard root else { problem(c, r, 400, "malformed", "not JSON"); return; }
    let p64, p_ok = json::as_string(json::member(root, "protected"));
    let b64, b_ok = json::as_string(json::member(root, "payload"));
    let s64, s_ok = json::as_string(json::member(root, "signature"));
    let header, h_ok = unbase64url(p64);
    let payload, y_ok = unbase64url(b64);
    let signature, g_ok = unbase64url(s64);
    guard p_ok && b_ok && s_ok && h_ok && y_ok && g_ok && signature.len == 64 else {
        problem(c, r, 400, "malformed", "not a flattened JWS"); return;
    }
    var hdoc:     json::Node[>..] = [];
    var hdecoded: u8[>..]         = [];
    let h, herr = json::parse(header, hdoc, hdecoded);
    guard h else { problem(c, r, 400, "malformed", "the protected header"); return; }
    let alg, a_ok = json::as_string(json::member(h, "alg"));
    let nonce, n_ok = json::as_string(json::member(h, "nonce"));
    let hurl, u_ok = json::as_string(json::member(h, "url"));
    let kid, k_ok = json::as_string(json::member(h, "kid"));
    let jwk = json::member(h, "jwk");
    guard a_ok && alg == "ES256" && u_ok && hurl == url else { problem(c, r, 400, "malformed", "alg or url"); return; }
    guard n_ok && nonce == str("n", c.nonce) else { problem(c, r, 400, "badNonce", "a stale nonce"); return; }
    if c.bad_nonces > 0 {
        c.bad_nonces--;
        problem(c, r, 400, "badNonce", "refused for the test");
        return;
    }

    if path == "/account" {
        guard jwk && !k_ok else { problem(c, r, 400, "malformed", "newAccount takes a jwk"); return; }
        var pdoc:     json::Node[>..] = [];
        var pdecoded: u8[>..]         = [];
        let pl, perr = json::parse(payload, pdoc, pdecoded);
        let tos, t_ok = json::as_bool(json::member(pl, "termsOfServiceAgreed"));
        guard t_ok && tos else { problem(c, r, 400, "malformed", "terms not agreed"); return; }
        let x, x_ok = json::as_string(json::member(jwk, "x"));
        let y, y_ok = json::as_string(json::member(jwk, "y"));
        guard x_ok && y_ok else { problem(c, r, 400, "malformed", "the jwk"); return; }
        if c.eab_kid.len > 0 {
            let why = binding(c, json::member(pl, "externalAccountBinding"), url, x, y);
            print("  binding: ", if why.len == 0 { "ok" } else { why });
            guard why.len == 0 else { problem(c, r, 400, "externalAccountRequired", why); return; }
        }
        var key: u8[>..] = [];
        format(key, x, ".", y);
        r.location.append(str(BASE, "/acct/1"));
        if c.jwk == key { reply(c, r, 200, "{\"status\":\"valid\"}"); return; }
        c.jwk.clear();
        c.jwk.append(key);
        c.accounts++;
        reply(c, r, 201, "{\"status\":\"valid\"}");
        return;
    }
    guard k_ok && kid == str(BASE, "/acct/1") && !jwk else { problem(c, r, 401, "unauthorized", "no account"); return; }

    if path == "/order" {
        if c.refuse_order { problem(c, r, 403, "rejectedIdentifier", "the test refuses it"); return; }
        if c.limited > 0 {
            r.retry_after = c.limited;
            problem(c, r, 429, "rateLimited", "too many");
            return;
        }
        var pdoc:     json::Node[>..] = [];
        var pdecoded: u8[>..]         = [];
        let pl, perr = json::parse(payload, pdoc, pdecoded);
        let ids = json::member(pl, "identifiers");
        guard ids else { problem(c, r, 400, "malformed", "no identifiers"); return; }
        c.domains.clear();
        c.valid.clear();
        c.invalid.clear();
        c.finalized = false;
        json::each(ids) { id =>
            let v, ok = json::as_string(json::member(id, "value"));
            if ok { c.domains.append(v); c.domains.push('\n'); }
            if ok && c.authorized { c.valid.append(v); c.valid.push('\n'); }
        };
        r.location.append(str(BASE, "/order/1"));
        reply(c, r, 201, order_body(c));
        return;
    }
    guard b64.len == 0 || starts_with(path, "/chal/") || starts_with(path, "/http/") || starts_with(path, "/finalize/") else {
        problem(c, r, 400, "malformed", "a POST-as-GET with a payload"); return;
    }
    if starts_with(path, "/authz/") {
        let name = path[7..];
        guard has(c.domains, name) else { problem(c, r, 404, "malformed", "no such authorization"); return; }
        if c.processing > 0 && !has(c.valid, name) && !has(c.invalid, name) {
            c.processing--;
            if c.processing == 0 {
                if c.fail_challenge || c.fail_type == c.answered { c.invalid.append(name); c.invalid.push('\n'); }
                else { c.valid.append(name); c.valid.push('\n'); }
            }
        }
        r.retry_after = 1;
        reply(c, r, 200, authz_body(c, name));
        return;
    }
    if starts_with(path, "/chal/") {
        let name = path[6..];
        guard has(c.domains, name) else { problem(c, r, 404, "malformed", "no such challenge"); return; }
        guard has(c.site.serving, name) else { problem(c, r, 400, "connection", "nothing serves the challenge"); return; }
        c.processing = 2;
        c.answered.clear();
        c.answered.append("tls-alpn-01");
        reply(c, r, 200, "{\"type\":\"tls-alpn-01\",\"status\":\"processing\"}");
        return;
    }
    if starts_with(path, "/http/") {
        let name = path[6..];
        guard has(c.domains, name) else { problem(c, r, 404, "malformed", "no such challenge"); return; }
        let jwk = c.jwk[..find(c.jwk, ".")];
        let expected = str(http_token(c, name), ".", acme::thumbprint(str("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"", jwk,
                                                                        "\",\"y\":\"", c.jwk[jwk.len + 1..], "\"}")));
        guard has(c.site.answers, expected) else { problem(c, r, 400, "incorrectResponse", "nothing serves the key authorization"); return; }
        c.processing = 2;
        c.answered.clear();
        c.answered.append("http-01");
        reply(c, r, 200, "{\"type\":\"http-01\",\"status\":\"processing\"}");
        return;
    }
    if path == "/order/1" {
        if c.finalized && c.processing > 0 { c.processing--; }
        reply(c, r, 200, order_body(c));
        if !c.finalized && c.order_lag > 0 { c.order_lag--; }
        return;
    }
    if path == "/finalize/1" {
        var pdoc:     json::Node[>..] = [];
        var pdecoded: u8[>..]         = [];
        let pl, perr = json::parse(payload, pdoc, pdecoded);
        let csr64, ok = json::as_string(json::member(pl, "csr"));
        let csr, csr_ok = unbase64url(csr64);
        guard ok && csr_ok && csr.len > 100 else { problem(c, r, 400, "badCSR", "no CSR"); return; }
        var names: (const u8[:])[>..] = [];
        each_split(c.domains, '\n') { if it.len > 0 { names.push(it); } };
        let failed = tls::run() {
            let k = tls::key_generate(tls::P256);
            c.cert.clear();
            c.cert.append(tls::self_signed(k, names, 90));
            tls::free(k);
        };
        for e in failed { acme::fail(str("fake: the certificate: ", e.message)); }
        c.finalized = true;
        c.processing = 1;
        reply(c, r, 200, order_body(c));
        return;
    }
    if path == "/cert/1" {
        guard c.finalized && c.processing == 0 else { problem(c, r, 404, "malformed", "no certificate yet"); return; }
        reply(c, r, 200, c.cert);
        return;
    }
    problem(c, r, 404, "malformed", "no such resource");
}

// What's wrong with newAccount's externalAccountBinding, eab, for the account
// key x and y, or "" when nothing is: RFC 8555, section 7.3.4.
fn binding(c: Ca&, eab: json::Node?, url: const u8[:], x: const u8[:], y: const u8[:]) -> u8[>..] {
    guard eab else { return str("no externalAccountBinding"); }
    let p64, p_ok = json::as_string(json::member(eab, "protected"));
    let b64, b_ok = json::as_string(json::member(eab, "payload"));
    let s64, s_ok = json::as_string(json::member(eab, "signature"));
    let header, h_ok = unbase64url(p64);
    let payload, y_ok = unbase64url(b64);
    let signature, g_ok = unbase64url(s64);
    guard p_ok && b_ok && s_ok && h_ok && y_ok && g_ok else { return str("not a flattened JWS"); }
    var hdoc:     json::Node[>..] = [];
    var hdecoded: u8[>..]         = [];
    let h, herr = json::parse(header, hdoc, hdecoded);
    let alg, a_ok = json::as_string(json::member(h, "alg"));
    let kid, k_ok = json::as_string(json::member(h, "kid"));
    let hurl, u_ok = json::as_string(json::member(h, "url"));
    guard a_ok && alg == "HS256" && k_ok && kid == c.eab_kid && u_ok && hurl == url && !json::member(h, "nonce") else {
        return str("the binding's header");
    }
    var pdoc:     json::Node[>..] = [];
    var pdecoded: u8[>..]         = [];
    let jwk, perr = json::parse(payload, pdoc, pdecoded);
    let jx, jx_ok = json::as_string(json::member(jwk, "x"));
    let jy, jy_ok = json::as_string(json::member(jwk, "y"));
    guard jx_ok && jy_ok && jx == x && jy == y else { return str("the binding's key isn't the account's"); }
    var input: u8[>..] = [];
    format(input, p64, ".", b64);
    guard signature == hash::hmac_sha256(c.eab_key, input) else { return str("the binding's MAC"); }
    return [];
}

fn order_body(c: Ca&) -> u8[>..] {
    var all_valid = true;
    var any_invalid = false;
    each_split(c.domains, '\n') {
        if it.len > 0 && !has(c.valid, it) { all_valid = false; }
        if it.len > 0 && has(c.invalid, it) { any_invalid = true; }
    };
    let status = if any_invalid { "invalid" } else if !all_valid || c.order_lag > 0 { "pending" }
                 else if !c.finalized { "ready" } else if c.processing > 0 { "processing" } else { "valid" };
    var out: u8[>..] = [];
    format(out, "{\"status\":\"", status, "\",\"authorizations\":[");
    var first = true;
    each_split(c.domains, '\n') {
        if it.len > 0 {
            if !first { out.push(','); }
            format(out, "\"", BASE, "/authz/", it, "\"");
            first = false;
        }
    };
    format(out, "],\"finalize\":\"", BASE, "/finalize/1\"");
    if status == "valid" { format(out, ",\"certificate\":\"", BASE, "/cert/1\""); }
    out.push('}');
    return out;
}

// An http-01 challenge's token: c.token when set, or "h_" and name, its dots
// as underscores.
fn http_token(c: const Ca&, name: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    if c.token_set {
        out.append(c.token);
        return out;
    }
    out.append("h_");
    for b in name { out.push(if b == '.' { '_' } else { b }); }
    return out;
}

fn authz_body(c: Ca&, name: const u8[:]) -> u8[>..] {
    let status = if has(c.valid, name) { "valid" } else if has(c.invalid, name) { "invalid" } else { "pending" };
    let error: const u8[:] = if status == "invalid" {
        ",\"error\":{\"type\":\"urn:ietf:params:acme:error:incorrectResponse\",\"detail\":\"the test's answer\"}"
    } else { "" };
    var out: u8[>..] = [];
    format(out, "{\"identifier\":{\"type\":\"dns\",\"value\":\"", if c.stray { "elsewhere.test" } else { name }, "\"},\"status\":\"", status,
           "\",\"challenges\":[");
    if c.offer_type != "tls-alpn-01" {
        format(out, "{\"type\":\"http-01\",\"url\":\"", BASE, "/http/", name, "\",\"token\":");
        json::format_string(out, http_token(c, name));
        format(out, ",\"status\":\"", status, "\"", error, "}");
    }
    if c.offer_type.len == 0 { out.push(','); }
    if c.offer_type != "http-01" {
        format(out, "{\"type\":\"tls-alpn-01\",\"url\":\"", BASE, "/chal/", name, "\",\"token\":\"tok-", name,
               "\",\"status\":\"", status, "\"", error, "}");
    }
    out.append("]}");
    return out;
}
