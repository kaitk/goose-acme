// acme::answer, port 80's side of HTTP-01: a challenge the lane opens is
// answered at once, in any thread, with its key authorization, until the lane
// closes it; another replaces it; and other paths, other methods, and tokens
// that aren't exactly the open one, such as paths that would climb out or
// escaped ones, are left to the program. Then a key authorization that doesn't
// fit, and a service without a lane.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@b55ecfd414ff4fc7a75abab62f3ddce43b6ab232";
import http from "github.com/kaitk/goose-http@293c146499f9df81adb191d5565b6bf1ae523663";
import http.tls;
import acme from "../../";
import acme.serve;
import check from "../check/";

let PREFIX = "/.well-known/acme-challenge/";

// What answer writes for a request, or "" when it leaves it to the program.
fn answered(service: acme::Service, method: const u8[:], target: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var keep = true;
    var st = http::Stream { .. };
    let reply = http::Reply { buf: out, common: "", keep_alive: keep, minor: 1, head: method == "HEAD", stream: st };
    let req = http::Request { method: method, target: target, minor: 1, keep_alive: true, body: 0, chunked: false,
                              expect: false, len: 0, fields: "" };
    let did = acme::answer(service, req, reply);
    assert(did == (out.len > 0));
    return out;
}

fn ask(service: acme::Service, method: const u8[:], target: const u8[:]) {
    let out = answered(service, method, target);
    guard out.len > 0 else { print(method, " ", target, ": left to the program"); return; }
    let head = find(out, "\r\n\r\n");
    print(method, " ", target, ": ", out[..find(out, "\r\n")], ", \"", out[head + 4..], "\"");
}

fn http01(token: const u8[:], key_authorization: const u8[:]) -> acme::Challenge {
    return acme::Challenge.Http01 { name: "a.test", token: token, key_authorization: key_authorization };
}

fn start(a: acme::Answers&, token: const u8[:], key_authorization: const u8[:]) {
    let failed = acme::run() { acme::challenge_start(a, http01(token, key_authorization)); };
    for e in failed { print("error: ", e.message); }
}

// Asks for one token until it's told to stop: every answer is whole.
thread_fn asker(service: acme::Service) {
    var whole = true;
    var seen = 0;
    while !acme::stopping(service.lane) {
        let out = answered(service, "GET", str(PREFIX, "tok"));
        guard out.len > 0 else { continue; }
        seen++;
        whole = whole && (ends_with(out, "\r\n\r\ntok.first") || ends_with(out, "\r\n\r\ntok.the-second"));
    }
    qput(whole && seen > 0);
}

fn main() {
    let service = acme::Service { lane: acme::Lane { id: acme::lane_new_c() }, .. };
    var a = acme::Answers { lane: service.lane, table: tls::Table { .. } };

    print("before any challenge:");
    ask(service, "GET", str(PREFIX, "tok1"));
    ask(service, "GET", PREFIX);
    ask(service, "GET", "/");
    ask(service, "GET", "/.well-known/other");

    print("a challenge:");
    start(a, "tok1", "tok1.thumb");
    ask(service, "GET", str(PREFIX, "tok1"));
    ask(service, "HEAD", str(PREFIX, "tok1"));
    ask(service, "GET", str(PREFIX, "tok1?x=1"));
    ask(service, "GET", str("http://a.test", PREFIX, "tok1"));
    ask(service, "POST", str(PREFIX, "tok1"));
    ask(service, "DELETE", str(PREFIX, "tok1"));
    for t in ["", "tok", "tok12", "TOK1", "tok1/", "tok1.thumb", "%74ok1", "../tok1", "tok1%00", "./tok1", "tok1 "] {
        ask(service, "GET", str(PREFIX, t));
    }
    ask(service, "GET", str("/x", PREFIX, "tok1"));

    print("another in its place, and ended:");
    start(a, "tok2", "tok2.thumb");
    ask(service, "GET", str(PREFIX, "tok1"));
    ask(service, "GET", str(PREFIX, "tok2"));
    acme::challenge_end(a, http01("tok2", "tok2.thumb"));
    ask(service, "GET", str(PREFIX, "tok2"));

    print("the longest token, and one byte more:");
    var token: u8[>..] = [];
    push_n(token, 't', 276);
    let thumb = ".0123456789012345678901234567890123456789012";
    start(a, token, str(token, thumb));
    check::that("answered", ends_with(answered(service, "GET", str(PREFIX, token)), thumb));
    token.push('t');
    start(a, token, str(token, thumb));
    check::that("not answered", answered(service, "GET", str(PREFIX, token)).len == 0);
    check::that("nor the one before", answered(service, "GET", str(PREFIX, token[1..])).len == 0);

    print("asked by threads while it changes:");
    for i in 4 { thread_spawn(asker, service); }
    for i in 20000 {
        start(a, "tok", if i % 2 == 0 { "tok.first" } else { "tok.the-second" });
        if i % 3 == 0 { acme::challenge_end(a, http01("tok", "")); }
    }
    start(a, "tok", "tok.first");
    sleep_ms(100);
    check::that("no lane has ended yet", !acme::lane_stop_c(service.lane.id, 0));
    var whole = true;
    for i in 4 { whole = qget<bool>() && whole; }
    check::that("every answer whole", whole);

    print("without a lane:");
    ask(acme::Service { .. }, "GET", str(PREFIX, "tok"));
    check::that("stopped at once", acme::stop(acme::Service { .. }, 0));
}
