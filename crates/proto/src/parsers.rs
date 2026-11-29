//! Shared parser corpus for Rust (JavaScript runner:
//! test/parser_corpus.mjs). Each case takes the canonical JSON text of one frame made by the
//! sender T (or raw message bodies), applies the case's text mutations and byte substitution,
//! delivers it to the receiver R and records R's whole observable state (`state`). The test fails
//! if the members named by a case's `expect` differ from it; the whole states are written to
//! target/parser-corpus-rust.json, which the JS runner compares member by member.
use super::*;
use serde_json::{json, Value};

const CORPUS: &str = include_str!("../../../test/vectors/parser-corpus.json");
const URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// End (exclusive) of the JSON value starting at `i`.
fn value_end(t: &[u8], i: usize) -> usize {
    let (mut depth, mut j, mut s) = (0i32, i, false);
    while j < t.len() {
        let c = t[j];
        if s {
            if c == b'\\' {
                j += 1;
            } else if c == b'"' {
                s = false;
                if depth == 0 {
                    return j + 1;
                }
            }
        } else {
            match c {
                b'"' => s = true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' if depth > 0 => {
                    depth -= 1;
                    if depth == 0 {
                        return j + 1;
                    }
                }
                b',' | b']' | b'}' => return j,
                _ => {}
            }
        }
        j += 1;
    }
    panic!("unterminated value");
}

/// (start of `"field":`, start of its value, end of its value), first occurrence.
fn member(t: &str, field: &str) -> (usize, usize, usize) {
    let key = format!("\"{field}\":");
    let k = t.find(&key).unwrap_or_else(|| panic!("no member {field} in {t}"));
    let v = k + key.len();
    (k, v, value_end(t.as_bytes(), v))
}

/// The object starting at `i` rewritten as the array of its member values, in order.
fn to_array(t: &str, i: usize) -> String {
    let b = t.as_bytes();
    assert_eq!(b[i], b'{', "toarray: no object at {i}");
    let (mut j, mut vals) = (i + 1, vec![]);
    while b[j] != b'}' {
        let v = value_end(b, j) + 1;
        let e = value_end(b, v);
        vals.push(&t[v..e]);
        j = if b[e] == b',' { e + 1 } else { e };
    }
    format!("{}[{}]{}", &t[..i], vals.join(","), &t[j + 1..])
}

fn mutate(mut t: String, ops: &[Value]) -> String {
    for op in ops {
        let field = op["field"].as_str().unwrap_or("");
        t = match op["op"].as_str().unwrap() {
            "replace" => {
                let (from, to) = (op["from"].as_str().unwrap(), op["to"].as_str().unwrap());
                assert_eq!(t.matches(from).count(), 1, "replace target {from}");
                t.replacen(from, to, 1)
            }
            "set" => {
                let (_, v, e) = member(&t, field);
                format!("{}{}{}", &t[..v], op["raw"].as_str().unwrap(), &t[e..])
            }
            "drop" => {
                let (k, _, e) = member(&t, field);
                if t.as_bytes()[k - 1] == b',' { format!("{}{}", &t[..k - 1], &t[e..]) } else { format!("{}{}", &t[..k], &t[e + 1..]) }
            }
            "dup" => {
                let (k, _, e) = member(&t, field);
                format!("{},{}{}", &t[..e], &t[k..e], &t[e..])
            }
            "b64tail" => {
                let (_, v, e) = member(&t, field);
                let len = e - v - 2;
                assert!(len % 4 != 0, "{field}: no unused bits");
                let last = e - 2;
                let x = URL.iter().position(|c| *c == t.as_bytes()[last]).expect("base64 char");
                assert_eq!(x & 1, 0, "{field}: not canonical to start with");
                format!("{}{}{}", &t[..last], URL[x | 1] as char, &t[last + 1..])
            }
            "toarray" => {
                let i = match op["after"].as_str() {
                    None => 0,
                    Some(a) => {
                        assert_eq!(t.matches(a).count(), 1, "toarray target {a}");
                        t.find(a).unwrap() + a.len()
                    }
                };
                to_array(&t, i)
            }
            o => panic!("unknown op {o}"),
        };
    }
    t
}

fn inner(key: &[u8; 32], room_id: &[u8; 32], f: &[u8]) -> String {
    let p = open(key, &f[..12], room_id, &f[12..]).expect("own frame opens");
    let len = u32::from_be_bytes(p[..4].try_into().unwrap()) as usize;
    String::from_utf8(p[4..4 + len].to_vec()).unwrap()
}

fn event(e: &Event) -> Value {
    match e {
        Event::Msg { text, ttl, once, .. } => json!({"type": "msg", "text": text, "ttl": ttl, "once": once}),
        Event::FileStart { name, size, .. } => json!({"type": "filestart", "name": name, "size": size}),
        Event::Join { .. } => json!({"type": "join"}),
        Event::Leave { .. } => json!({"type": "leave"}),
        Event::Gap { missed, .. } => json!({"type": "gap", "missed": missed}),
        Event::File { name, .. } => json!({"type": "file", "name": name}),
    }
}

/// The case's `bytes` substitution on one text, as raw bytes: (bytes, substitutions made).
fn raw(case: &Value, t: String) -> (Vec<u8>, usize) {
    let mut b = t.into_bytes();
    let Some(from) = case["bytes"]["from"].as_str().map(str::as_bytes) else { return (b, 0) };
    let hex = case["bytes"]["hex"].as_str().unwrap();
    let to: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    let hits: Vec<usize> = (0..b.len()).filter(|&i| b[i..].starts_with(from)).collect();
    if let [i] = hits[..] {
        b.splice(i..i + from.len(), to);
    }
    (b, hits.len())
}

/// A raw body on T's chain: what `send_body` does, with the bytes given.
fn raw_body(t: &mut Session, j: &[u8]) -> Vec<u8> {
    let mut pt = vec![0u8; BODY];
    pt[..4].copy_from_slice(&(j.len() as u32).to_be_bytes());
    pt[4..4 + j.len()].copy_from_slice(j);
    let (nonce, ct) = seal(&hmac(&t.ck, 1), &cat(&[b"cw4msg", &t.id, &be(t.g), &be(t.n)]), &pt);
    let sig = t.sign(&cat(&[b"cw4msg", &t.room_id, &t.id, &be(t.g), &be(t.n), &nonce, &ct]));
    let f = t.frame_own(&Inner::Msg { from: b64(&t.id), g: t.g, n: t.n, nonce: b64(&nonce), ct: b64(&ct), sig }).unwrap();
    t.ck = hmac(&t.ck, 2);
    t.n += 1;
    f
}

/// R's whole observable state after the case: the events and replies of the delivered frame(s),
/// R's members and transfers, and T as R sees it.
fn state(r: &Session, tid: &Id, ev: &[Event], replies: usize) -> Value {
    let peer = r.peers.get(tid).map(|p| {
        json!({"e": p.e, "g": p.g, "n": p.n, "reported": p.reported, "hb": p.hb, "ck": p.ck.is_some(), "fks": p.fks.len()})
    });
    json!({"events": ev.iter().map(event).collect::<Vec<_>>(), "replies": replies, "peers": r.peers.len(), "incoming": r.incoming.len(), "peer": peer})
}

/// The members of a state that a case's `expect` names (T's fields directly, as `e`, `g`, ...).
fn project(s: &Value, expect: &Value) -> Value {
    let ev = s["events"].as_array().unwrap();
    let pick = |k: &str| match k {
        "joined" => json!(ev.iter().any(|e| e["type"] == "join")),
        "texts" => json!(ev.iter().filter(|e| e["type"] == "msg").map(|e| e["text"].clone()).collect::<Vec<_>>()),
        "events" | "replies" | "peers" | "incoming" => s[k].clone(),
        _ => s["peer"][k].clone(),
    };
    Value::Object(expect.as_object().unwrap().keys().map(|k| (k.clone(), pick(k))).collect())
}

fn run(case: &Value) -> Value {
    let secret = new_secret();
    // R and T, each in the other's view, as after a join.
    let mut s = vec![Session::new(&secret, "", "r", 0), Session::new(&secret, "", "t", 0)];
    let tid = s[1].id;
    let ops = case["ops"].as_array().cloned().unwrap_or_default();
    let mut hits = 0;
    let st = if case["frame"] == "hello" {
        let t = &s[1];
        let (b, h) = raw(case, mutate(inner(&t.room_key, &t.room_id, &t.hello(false).unwrap()), &ops));
        hits += h;
        let f = t.frame_bytes(&t.room_key, &b).unwrap();
        let (out, ev) = s[0].handle(&f, 0);
        state(&s[0], &tid, &ev, out.len())
    } else {
        let h = s[1].hello(false).unwrap();
        let mut q = vec![(1usize, h)];
        while let Some((from, f)) = q.pop() {
            let to = 1 - from;
            q.extend(s[to].handle(&f, 0).0.into_iter().map(|o| (to, o)));
        }
        let (r, t) = s.split_at_mut(1);
        let (r, t) = (&mut r[0], &mut t[0]);
        let fk = *t.fk;
        let rk = *r.room_key;
        let mut deliver = |r: &mut Session, key: &[u8; 32], f: &[u8]| {
            let (b, h) = raw(case, mutate(inner(key, &r.room_id, f), &ops));
            hits += h;
            let g = r.frame_bytes(key, &b).unwrap();
            r.handle(&g, 0)
        };
        let (out, ev) = match case["frame"].as_str() {
            Some("rekey") => {
                let fr = t.rotate();
                deliver(r, &rk, &fr[0])
            }
            Some("keys") => {
                let fr = t.rotate();
                r.handle(&fr[0], 0);
                deliver(r, &rk, &fr[1])
            }
            Some("msg") => {
                let f = t.send("hi", 0, false).unwrap().remove(0);
                deliver(r, &fk, &f)
            }
            Some("hb") => {
                let f = t.tick(HEARTBEAT_MS).0.remove(0);
                deliver(r, &fk, &f)
            }
            Some("bye") => {
                let f = t.bye();
                deliver(r, &fk, &f)
            }
            _ => {
                // One body, or several in order on T's chain.
                let bodies = case["body"].as_array().cloned().unwrap_or_else(|| vec![case["body"].clone()]);
                let (mut out, mut ev) = (vec![], vec![]);
                for body in bodies {
                    let (b, h) = raw(case, body.as_str().unwrap().to_string());
                    hits += h;
                    let (o, e) = r.handle(&raw_body(t, &b), 0);
                    out.extend(o);
                    ev.extend(e);
                }
                (out, ev)
            }
        };
        state(r, &tid, &ev, out.len())
    };
    assert_eq!(hits, !case["bytes"].is_null() as usize, "{}: bytes substitutions", case["id"]);
    st
}

#[test]
fn parser_corpus() {
    let corpus: Value = serde_json::from_str(CORPUS).unwrap();
    let mut outcomes = serde_json::Map::new();
    let mut wrong = vec![];
    for case in corpus["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let st = run(case);
        let got = project(&st, &case["expect"]);
        if got != case["expect"] {
            wrong.push(format!("{id}: got {got}, expected {}", case["expect"]));
        }
        outcomes.insert(id.into(), st);
    }
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/parser-corpus-rust.json");
    std::fs::write(&out, serde_json::to_string_pretty(&outcomes).unwrap()).unwrap();
    assert!(wrong.is_empty(), "{} case(s) differ from the corpus:\n{}", wrong.len(), wrong.join("\n"));
}

/// Invite fragments: the parse each client must return for each shared vector (null: refused).
#[test]
fn fragment_vectors() {
    let corpus: Value = serde_json::from_str(CORPUS).unwrap();
    let mut wrong = vec![];
    for case in corpus["fragments"].as_array().unwrap() {
        let got = match parse_fragment(case["fragment"].as_str().unwrap()) {
            None => Value::Null,
            Some((secret, f)) => {
                assert_eq!(secret, std::array::from_fn::<u8, 32, _>(|i| i as u8), "{}", case["id"]);
                json!({"keyword": f.keyword, "crowd": f.crowd, "cover": f.cover, "blur": f.blur, "nodes": f.nodes})
            }
        };
        if got != case["expect"] {
            wrong.push(format!("{}: got {got}, expected {}", case["id"], case["expect"]));
        }
    }
    assert!(wrong.is_empty(), "{} fragment(s) differ:\n{}", wrong.len(), wrong.join("\n"));
}
