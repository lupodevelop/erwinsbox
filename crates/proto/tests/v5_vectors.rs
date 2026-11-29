//! Consumes the shared v5 corpus: every recorded verdict, the bytes recomputed from parsed frames, the canonical
//! re-encoding and the lease sequences. A missing file or an empty category is a failure, never a pass.
use erwinsbox_proto::v5;
use serde_json::Value;

fn corpus() -> Value {
    let p = format!("{}/../../test/vectors/v5/vectors.json", env!("CARGO_MANIFEST_DIR"));
    let s = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("vector corpus {p}: {e}"));
    serde_json::from_str(&s).expect("corpus is JSON")
}

fn cases(doc: &Value) -> &Vec<Value> {
    let c = doc["cases"].as_array().expect("cases");
    assert!(c.len() >= 80, "only {} cases", c.len());
    c
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing {k} in {v}"))
}

fn bytes(v: &Value, k: &str) -> Vec<u8> {
    v5::unhex(text(v, k)).unwrap_or_else(|_| panic!("bad hex in {k}"))
}

#[test]
fn every_verdict_is_the_recorded_one() {
    let doc = corpus();
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    for c in cases(&doc) {
        assert_eq!(v5::judge(c), text(c, "verdict"), "{}", text(c, "name"));
        *kinds.entry(text(c, "kind").to_string()).or_default() += 1;
    }
    for k in ["key", "record", "view", "approval", "admission", "close", "outer", "lease", "lease-clock", "join", "lreq", "vreq", "announce"] {
        assert!(kinds.get(k).copied().unwrap_or(0) > 0, "no case of kind {k}");
    }
}

#[test]
fn the_context_bytes_the_signature_the_associated_data_and_the_salt_are_recomputed_from_parsed_fields() {
    let doc = corpus();
    let (mut keys, mut recs) = (0, 0);
    for c in cases(&doc).iter().filter(|c| c.get("ctx").is_some()) {
        let rx = &c["rx"];
        let cn = v5::unwrap(&bytes(c, "inner")).expect("canonical");
        let ctx = match text(c, "kind") {
            "key" => {
                let f = v5::parse_key(&cn).expect("key frame");
                let to = bytes(rx, "to");
                let it = f.items.iter().find(|i| i.to == to).expect("item for the receiver");
                let ctx = v5::ctx_key(&bytes(rx, "room_id"), &bytes(rx, "incarnation"), &bytes(rx, "rules_hash"), &f.chk, &f.from, &it.to, &f.se, &it.re, &f.g, &f.n);
                assert_eq!(v5::hex(&[&ctx[..], &it.kct, &it.nonce, &it.ct].concat()), text(c, "sig_input"), "{}", text(c, "name"));
                assert_eq!(v5::hex(&v5::sha256(&ctx)), text(c, "kdf_salt"));
                if let Some(item) = c.get("item") {
                    assert_eq!(v5::hex(&v5::item_bytes(it)), item.as_str().unwrap());
                }
                keys += 1;
                ctx
            }
            "record" => {
                let f = v5::parse_record(&cn).expect("record frame");
                let members: Vec<Vec<u8>> = rx["members"].as_array().unwrap().iter().map(|m| v5::unhex(m.as_str().unwrap()).unwrap()).collect();
                let ctx = v5::ctx_rec(&bytes(rx, "room_id"), &bytes(rx, "incarnation"), &bytes(rx, "rules_hash"), &f.chk, &v5::scope_of(&members), &f.from, &f.g, &f.n);
                assert_eq!(v5::hex(&[&ctx[..], &f.nonce, &f.ct].concat()), text(c, "sig_input"), "{}", text(c, "name"));
                recs += 1;
                ctx
            }
            k => panic!("context recorded for kind {k}"),
        };
        assert_eq!(v5::hex(&ctx), text(c, "ctx"), "{}", text(c, "name"));
        assert_eq!(v5::hex(&ctx), text(c, "ad"), "{}", text(c, "name"));
    }
    assert!(keys >= 1 && recs >= 1, "keys {keys}, records {recs}");
}

#[test]
fn a_view_digest_is_the_hash_of_its_canonical_frame() {
    let doc = corpus();
    let mut n = 0;
    for c in cases(&doc).iter().filter(|c| c.get("digest").is_some()) {
        let cn = v5::unwrap(&bytes(c, "inner")).unwrap();
        assert_eq!(v5::hex(&v5::sha256(&cn)), text(c, "digest"));
        n += 1;
    }
    assert!(n >= 1);
}

#[test]
fn canonical_frames_reencode_byte_identically() {
    let doc = corpus();
    let mut n = 0;
    for c in cases(&doc) {
        let kind = text(c, "kind");
        if !["key", "record", "view", "approval", "admission", "close", "lease"].contains(&kind) {
            continue;
        }
        let inner = bytes(c, "inner");
        let Ok(cn) = v5::unwrap(&inner) else { continue };
        let tag = if kind == "admission" { "approval" } else { kind };
        let Ok(again) = v5::reencode(tag, &cn) else { continue };
        assert_eq!(v5::wrap(&again).unwrap(), inner, "{}", text(c, "name"));
        n += 1;
        if let Some(view) = c.get("view") {
            let raw = v5::unhex(view.as_str().unwrap()).unwrap();
            assert_eq!(v5::reencode("view", &raw).unwrap(), raw, "{}", text(c, "name"));
            n += 1;
        }
    }
    assert!(n >= 60, "only {n} frames re-encoded");
}

#[test]
fn the_lease_sequences_reproduce_every_recorded_state() {
    let doc = corpus();
    let seqs = doc["sequences"].as_array().expect("sequences");
    assert_eq!(seqs.len(), 4);
    for q in seqs {
        let got = v5::run_sequence(q);
        let want: Vec<Value> = q["steps"].as_array().unwrap().iter().map(|s| s["expect"].clone()).collect();
        assert!(!want.is_empty());
        assert_eq!(got, want, "{}", text(q, "name"));
    }
}

const BUILD_KINDS: [&str; 11] = ["key", "record", "view", "approval", "close", "lease", "outer", "join", "lreq", "vreq", "announce"];

fn builds(doc: &Value) -> &Vec<Value> {
    let b = doc["builds"].as_array().expect("the corpus has no builds");
    for k in BUILD_KINDS {
        assert!(b.iter().any(|x| x["kind"] == k), "no build of kind {k}");
    }
    b
}

/// The case the verifier sees for the frame a build produced.
fn case_of(b: &Value, out: &[u8]) -> Value {
    let kind = text(b, "kind");
    if kind == "outer" {
        let mut c = b["rx"].clone();
        c["kind"] = kind.into();
        c["frame"] = v5::hex(out).into();
        c
    } else {
        serde_json::json!({"kind": kind, "rx": b["rx"], "inner": v5::hex(out)})
    }
}

/// Every string of an input with the path that reaches it.
fn paths(v: &Value, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match v {
        Value::String(_) => out.push(at.clone()),
        Value::Object(m) => m.iter().for_each(|(k, x)| {
            at.push(k.clone());
            paths(x, at, out);
            at.pop();
        }),
        Value::Array(a) => a.iter().enumerate().for_each(|(i, x)| {
            at.push(i.to_string());
            paths(x, at, out);
            at.pop();
        }),
        _ => {}
    }
}

fn flipped(v: &Value, at: &[String]) -> Value {
    let mut w = v.clone();
    let mut node = &mut w;
    for k in at {
        node = if node.is_array() { &mut node[k.parse::<usize>().unwrap()] } else { &mut node[k.as_str()] };
    }
    let mut b = v5::unhex(node.as_str().unwrap()).unwrap();
    b[0] ^= 1;
    *node = v5::hex(&b).into();
    w
}

#[test]
fn every_build_reproduces_the_recorded_frame_byte_for_byte() {
    let doc = corpus();
    for b in builds(&doc) {
        let out = v5::build(text(b, "kind"), &b["in"]).unwrap_or_else(|e| panic!("{}: {e}", text(b, "name")));
        assert_eq!(v5::hex(&out), text(b, "out"), "{}", text(b, "name"));
    }
}

#[test]
fn the_verifier_accepts_every_built_frame_with_the_recorded_verdict() {
    let doc = corpus();
    for b in builds(&doc) {
        let out = bytes(b, "out");
        assert_eq!(v5::judge(&case_of(b, &out)), text(b, "verdict"), "{}", text(b, "name"));
    }
}

#[test]
fn every_input_field_changes_the_output_or_stops_the_build() {
    let doc = corpus();
    let mut n = 0;
    for b in builds(&doc) {
        let (kind, want) = (text(b, "kind"), text(b, "out"));
        let mut ps = Vec::new();
        paths(&b["in"], &mut Vec::new(), &mut ps);
        assert!(ps.len() >= 3, "{}", text(b, "name"));
        for p in ps {
            if let Ok(out) = v5::build(kind, &flipped(&b["in"], &p)) {
                assert_ne!(v5::hex(&out), want, "{}: {p:?}", text(b, "name"));
            }
            n += 1;
        }
    }
    assert!(n >= 80, "only {n} inputs flipped");
}

#[test]
fn an_input_that_is_missing_or_not_hex_stops_the_build() {
    let doc = corpus();
    for b in builds(&doc) {
        let kind = text(b, "kind");
        let mut bad = b["in"].clone();
        bad.as_object_mut().unwrap().retain(|k, _| k != "room_id");
        assert!(v5::build(kind, &bad).is_err(), "{}", text(b, "name"));
        assert!(v5::build(kind, &serde_json::json!({})).is_err());
    }
    assert!(v5::build("announce", &doc["builds"][0]["in"]).is_err());
}

/// The invitation: fragments parsed or refused, the room derived from S, the incarnation and the keyword as typed, the rules hash, the safety hash.
#[test]
fn the_invitation_vectors_are_reproduced() {
    let doc = corpus();
    let inv = &doc["invites"];
    let list = |k: &str| inv[k].as_array().unwrap_or_else(|| panic!("no invites.{k}")).clone();
    for l in list("links") {
        let got = v5::parse_invite(text(&l, "fragment"));
        let want = &l["invite"];
        match got {
            None => assert!(want.is_null(), "{} is refused", text(&l, "name")),
            Some(i) => {
                assert_eq!(serde_json::json!({"secret": v5::hex(&i.secret), "incarnation": v5::hex(&i.incarnation), "authority": v5::hex(&i.authority), "keyword": i.keyword}), *want, "{}", text(&l, "name"));
                assert_eq!(v5::invite_fragment(&i), text(&l, "fragment"));
            }
        }
    }
    for r in list("rooms") {
        let (id, key) = v5::derive_room(&bytes(&r, "secret"), &bytes(&r, "incarnation"), text(&r, "keyword"));
        assert_eq!((v5::hex(&id), v5::hex(&key)), (text(&r, "room_id").to_string(), text(&r, "room_key").to_string()), "{}", text(&r, "name"));
    }
    for r in list("rules") {
        assert_eq!(v5::hex(&v5::rules_hash(r["keyword"].as_bool().unwrap())), text(&r, "rules_hash"));
    }
    for x in list("sas") {
        let ids: Vec<Vec<u8>> = x["ids"].as_array().unwrap().iter().map(|i| v5::unhex(i.as_str().unwrap()).unwrap()).collect();
        assert_eq!(v5::hex(&v5::sas(&bytes(&x, "room_id"), &ids)), text(&x, "sas"), "{}", text(&x, "name"));
    }
}

/// Record payloads: the verdict, the parsed fields, and the fields encoded back to the same bytes. Every kind is accepted at least once.
#[test]
fn every_payload_has_its_verdict_and_its_fields() {
    let doc = corpus();
    let pls = doc["payloads"].as_array().expect("the corpus has no payloads");
    for pc in pls {
        let got = v5::parse_payload(&bytes(pc, "payload"));
        if text(pc, "verdict") == "accept" {
            assert_eq!(got.as_ref().ok(), Some(&pc["fields"]), "{}", text(pc, "name"));
            assert_eq!(v5::hex(&v5::encode_payload(&pc["fields"]).unwrap()), text(pc, "payload"), "{}", text(pc, "name"));
        } else {
            assert_eq!(got.err().as_deref(), Some(text(pc, "verdict")), "{}", text(pc, "name"));
        }
    }
    for k in ["text", "file", "voice", "chunk", "pad"] {
        assert!(pls.iter().any(|x| x["fields"]["kind"] == k), "no accepted payload of kind {k}");
    }
    assert!(pls.iter().filter(|x| x["verdict"] != "accept").count() >= 30);
}

/// 2,816 data bytes leave one zero byte in the body; 2,817 fill it and build, and the verifier refuses the payload; 2,818 do not build.
#[test]
fn a_chunk_fits_the_record_up_to_its_limit() {
    let doc = corpus();
    let full = builds(&doc).iter().find(|b| b["name"] == "build/record-chunk-full").expect("full chunk build");
    let with = |extra: &str| {
        let mut i = full["in"].clone();
        i["payload"] = format!("{}{extra}", text(&full["in"], "payload")).into();
        v5::build("record", &i)
    };
    let fills = with("00").expect("2,817 data bytes fill the body");
    let case = serde_json::json!({"kind": "record", "rx": full["rx"], "inner": v5::hex(&fills)});
    assert_eq!(v5::judge(&case), "refuse:payload");
    assert!(with("0000").is_err());
    let t = builds(&doc).iter().find(|b| b["name"] == "build/record-text").unwrap();
    assert_eq!(v5::hex(&v5::text_payload(b"ciao", 30, true)), text(&t["in"], "payload"));
}
