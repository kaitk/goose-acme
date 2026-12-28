// How long acme.serve's lane waits after each failure in a row, which of the
// names due it tries next, and what serve refuses to start with.
import std;
import os;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@05807d55ed493c47ff70e686040b8aac9680e09f";
import http from "github.com/kaitk/goose-http@2e41edcb1b0f717c3b00cc63fc1dbe6187587e05";
import http.tls;
import acme from "../../";
import acme.serve;
import check from "../check/";

fn waits(label: const u8[:], least: i64) {
    var out: u8[>..] = [];
    for i in 9 { format(out, " ", acme::retry_wait(i + 1, least)); }
    print(label, ":", out);
}

fn refuses(label: const u8[:], p: acme::Plan, names: const u8[:][:], table: tls::Table) {
    let service, why = acme::serve(p, names, table);
    print(label, ": ", why);
    check::that("  and no lane to stop", why.len > 0 && acme::stop(service, 0));
}

fn main() {
    waits("a CA that can't be reached", 0);
    waits("a challenge refused", acme::REFUSED_WAIT);
    waits("a Retry-After of two hours", 7200);
    waits("a Retry-After of ten days", 864000);
    check::eq("Retry-After: 120", acme::seconds_until("120", 0), 120);
    check::eq("Retry-After: -5", acme::seconds_until("-5", 0), 0);
    check::eq("Retry-After: a date", acme::seconds_until("Thu, 01 Jan 1970 00:10:00 GMT", 60), 540);
    check::eq("Retry-After: a date gone by", acme::seconds_until("Thu, 01 Jan 1970 00:10:00 GMT", 900), 0);
    check::eq("Retry-After: soon", acme::seconds_until("soon", 0), 0);

    // Each try fails and is due again at once: the names take turns, the one
    // that never failed first.
    var held: acme::Held[>..] = [];
    held.push(acme::Held { name: "a", next: 0, failures: 3 });
    held.push(acme::Held { name: "b", next: 5 });
    held.push(acme::Held { name: "c", next: 4, failures: 3 });
    check::eq("none due", acme::next_due(held, -1), -1);
    var turns: u8[>..] = [];
    for now in 10..20 {
        let i = acme::next_due(held, now);
        format(turns, " ", held[i].name);
        held[i].failures++;
        held[i].next = now;
    }
    print("names that keep failing:", turns);

    let table = tls::table();
    let dir = str(resource_dir(), "serve-refused");
    let one = ["example.test"];
    let none: (const u8[:])[] = [];
    let url = "https://127.0.0.1:1/dir";
    let good = acme::Plan { directory: url, cache: dir, .. };
    refuses("no names", good, none, table);
    for name in ["", "Example.test", "example.test.", "a..test", "-a.test", "a-.test", "*.example.test", "a_b.test", "a b.test",
                 "a\nb.test", "127.0.0.1", "::1", "https://example.test", "a/b"] {
        print(acme::names_error(["example.test", name]));
    }
    var label: u8[>..] = [];
    push_n(label, 'a', 64);
    label.append(".test");
    let long: const u8[:] = label;
    check::that("a label of 64 bytes, refused", acme::names_error([long]).len > 0);
    check::that("and one of 63, taken", acme::names_error([long[1..]]).len == 0);
    refuses("a name twice", good, ["example.test", "www.example.test", "example.test"], table);
    refuses("no table", good, one, tls::Table { .. });
    refuses("a directory over HTTP", acme::Plan { directory: "http://127.0.0.1/dir", cache: dir, .. }, one, table);
    refuses("no cache", acme::Plan { directory: url, .. }, one, table);
    refuses("an empty protocol", acme::Plan { directory: url, cache: dir, protocols: [""], .. }, one, table);
    let file = str(dir, "-file");
    write_file(file, "");
    let service, why = acme::serve(acme::Plan { directory: url, cache: str(file, "/acme"), .. }, one, table);
    check::that("a cache under a file, refused", starts_with(why, "can't make ") && ends_with(why, " a private directory"));
    delete_file(file);
    let service2, why2 = acme::serve(acme::Plan { directory: url, cache: dir, ca: "nonsense", .. }, one, table);
    check::that("a CA certificate that isn't one, refused", starts_with(why2, "the CA's own certificate: "));
    tls::free(table);
    delete_dir(dir);
}
