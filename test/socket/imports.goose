// A program that imports acme.socket and calls none of the calls that can
// fail compiles: scripts/test.sh checks it. Each such call is generic, so
// goose check doesn't take it as a root outside acme::run.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@bf2d6f471fd79b9391834226e51a39e3b308cf2d";
import http from "github.com/kaitk/goose-http@ebaf7e5746b363c35f2c405aa1518a08b13b5cef";
import acme from "../../";
import acme.socket;

fn main() {
    let u, ok = http::parse_url(acme::LETS_ENCRYPT);
    print(u.host, " ", ok);
}
