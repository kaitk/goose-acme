// acme::answer, a worker's HTTP-01 answers, in one thread: the lane's mail
// reaches the chooser at the next request for a challenge, which gets the key
// authorization while the challenge lasts and 404 after; other paths are left
// to the program; other methods, and tokens that aren't one the lane sent,
// such as paths that would climb out or escaped ones, get 404; and a fifth
// challenge open at once drops the oldest.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@v0.0.11";
import http from "github.com/kaitk/goose-http@v0.8.31";
import http.tls;
import acme from "../../";
import acme.serve;
import check from "../check/";

let PREFIX = "/.well-known/acme-challenge/";

// What answer does with a request: the response's status line and body, or
// that it left the request to the program.
fn ask(server: http::TlsServerOf<acme::Chooser>&, method: const u8[:], target: const u8[:]) {
    var out: u8[>..] = [];
    var keep = true;
    var st = http::Stream { .. };
    let reply = http::Reply { buf: out, common: "", keep_alive: keep, minor: 1, head: method == "HEAD", stream: st };
    let req = http::Request { method: method, target: target, minor: 1, keep_alive: true, body: 0, chunked: false,
                              expect: false, len: 0, fields: "" };
    let answered = acme::answer(server, req, reply);
    guard answered else {
        check::that(str(method, " ", target, ": left to the program, writing nothing"), out.len == 0);
        return;
    }
    let line = find(out, "\r\n");
    let head = find(out, "\r\n\r\n");
    print(method, " ", target, ": ", out[..line], ", \"", out[head + 4..], "\"");
}

fn http01(name: const u8[:], token: const u8[:], key_authorization: const u8[:]) -> acme::Challenge {
    return acme::Challenge.Http01 { name: name, token: token, key_authorization: key_authorization };
}

fn start(seats: const acme::Seats&, c: acme::Challenge) {
    let failed = acme::run() { acme::challenge_start(seats, c); };
    for e in failed { print("error: ", e.message); }
}

fn main() {
    let box, err = http::mail_open(16, 512);
    check::that("the chooser's box", err.code == 0);
    var server = http::TlsServerOf<acme::Chooser> { ctx: tls::Context { .. }, chooser: acme::Chooser { box: box, .. }, .. };
    var seats = acme::Seats { .. };
    seats.list.push(acme::Seat { to: http::address(box, 0) });

    print("before any challenge:");
    ask(server, "GET", str(PREFIX, "tok1"));
    ask(server, "GET", "/");
    ask(server, "GET", "/.well-known/acme-challengeX");
    ask(server, "GET", "/.well-known/other");

    print("a challenge:");
    start(seats, http01("a.test", "tok1", "tok1.thumb"));
    ask(server, "GET", str(PREFIX, "tok1"));
    ask(server, "HEAD", str(PREFIX, "tok1"));
    ask(server, "GET", str(PREFIX, "tok1?x=1"));
    ask(server, "GET", str("http://a.test", PREFIX, "tok1"));
    ask(server, "POST", str(PREFIX, "tok1"));
    ask(server, "DELETE", str(PREFIX, "tok1"));
    for t in ["", "tok", "tok12", "TOK1", "tok1/", "tok1.thumb", "%74ok1", "../tok1", "tok1%00", "./tok1", "tok1 "] {
        ask(server, "GET", str(PREFIX, t));
    }
    ask(server, "GET", str("/x", PREFIX, "tok1"));

    print("two at once, and one ended:");
    start(seats, http01("b.test", "tok2", "tok2.thumb"));
    acme::challenge_end(seats, http01("a.test", "tok1", "tok1.thumb"));
    ask(server, "GET", str(PREFIX, "tok1"));
    ask(server, "GET", str(PREFIX, "tok2"));

    print("the same token again, replacing its own:");
    start(seats, http01("b.test", "tok2", "tok2.other"));
    ask(server, "GET", str(PREFIX, "tok2"));
    check::eq("open", server.chooser.answers.len, 1);

    print("five open, the oldest dropped:");
    for t in ["tok3", "tok4", "tok5", "tok6"] { start(seats, http01("c.test", t, str(t, ".thumb"))); }
    ask(server, "GET", str(PREFIX, "tok2"));
    ask(server, "GET", str(PREFIX, "tok3"));
    ask(server, "GET", str(PREFIX, "tok6"));
    check::eq("open", server.chooser.answers.len, 4);

    print("a certificate's mail on the way, taken too:");
    acme::challenge_end(seats, acme::Challenge.TlsAlpn01 { name: "c.test", certificate: "", key: "" });
    acme::challenge_end(seats, http01("c.test", "tok6", "tok6.thumb"));
    ask(server, "GET", str(PREFIX, "tok6"));
    check::eq("choices", server.chooser.choices.len, 1);

    http::mail_close(box);
}
