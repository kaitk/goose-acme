// A program that imports acme.socket and calls none of the calls that can
// fail compiles: scripts/test.sh checks it. Each such call is generic, so
// goose check doesn't take it as a root outside acme::run.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@b55ecfd414ff4fc7a75abab62f3ddce43b6ab232";
import http from "github.com/kaitk/goose-http@08dc25822a9d268920d6f2a0be798803655bbc09";
import acme from "../../";
import acme.socket;

fn main() {
    let u, ok = http::parse_url(acme::LETS_ENCRYPT);
    print(u.host, " ", ok);
}
