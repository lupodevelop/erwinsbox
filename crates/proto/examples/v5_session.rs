//! The Rust side of the session test: one session per process, driven by JSON lines on stdin (`{op, ...}`), one JSON line out for each.
//! `new` {kind: creator|joiner, tag, invite?, params, now} builds the session (joiners through one `Load` per process; a refused one keeps the held session) with randomness taken from SHA-256 of `v5-session/<tag>/<counter>`;
//! `invite`, `join_request` {now}, `admit` {join_request, now}, `remove` {identity, now}, `receive` {frame, now}, `send` {text, now}, `tick` {now}, `rotate` {now}, `close` {now}, `state`, `authority` (whether the creator still holds the authority key), and `set_counter` {counter: 16 hex digits} and `set_epoch` {epoch: 8 hex digits}, which need the `testing` feature.
//! The decapsulations are counted here, by a wrapper around the real ML-KEM, and reported in `state`.
use erwinsbox_proto::v5_session::{Kem, Load, MlKem768, Now, Session};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::io::BufRead;
use std::rc::Rc;

struct Counting(Rc<Cell<u64>>);

impl Kem for Counting {
    fn public(&self, seed: &[u8]) -> Result<Vec<u8>, String> {
        MlKem768.public(seed)
    }

    fn encapsulate(&self, ek: &[u8], m: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        MlKem768.encapsulate(ek, m)
    }

    fn decapsulate(&self, seed: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
        self.0.set(self.0.get() + 1);
        MlKem768.decapsulate(seed, ct)
    }
}

fn stream(tag: String) -> Box<dyn FnMut(usize) -> Vec<u8>> {
    let mut i = 0u64;
    Box::new(move |n| {
        let mut out = vec![];
        while out.len() < n {
            out.extend(Sha256::digest(format!("v5-session/{tag}/{i}").as_bytes()));
            i += 1;
        }
        out.truncate(n);
        out
    })
}

fn now(j: &Value) -> Result<Now, String> {
    Now::from_json(&j["now"])
}

fn main() {
    let decaps = Rc::new(Cell::new(0u64));
    let mut session: Option<Session> = None;
    let mut load = Load::default();
    for line in std::io::stdin().lock().lines() {
        let j: Value = serde_json::from_str(&line.expect("a line")).expect("a JSON line");
        let reply = (|| -> Result<Value, String> {
            let op = j["op"].as_str().unwrap_or("");
            if op == "new" {
                let tag = j["tag"].as_str().unwrap_or("").to_string();
                let kem = Box::new(Counting(decaps.clone()));
                let made = match j["kind"].as_str() {
                    Some("creator") => Session::creator(stream(tag), kem, j["params"].clone(), now(&j)?),
                    _ => load.joiner(stream(tag), kem, j["params"].clone(), &j["invite"]),
                };
                return Ok(match made {
                    Ok(s) => {
                        session = Some(s);
                        json!({})
                    }
                    Err(e) => json!({"verdict": e}),
                });
            }
            let s = session.as_mut().ok_or("no session")?;
            Ok(match op {
                "invite" => s.invite(),
                "join_request" => s.join_request(now(&j)?),
                "admit" => s.admit(j["join_request"].as_str().unwrap_or(""), now(&j)?),
                "remove" => s.remove(j["identity"].as_str().unwrap_or(""), now(&j)?),
                "receive" => s.receive(j["frame"].as_str().unwrap_or(""), now(&j)?),
                "send" => s.send(j["text"].as_str().unwrap_or(""), now(&j)?),
                "send_unchecked" => s.send_unchecked_for_test(j["text"].as_str().unwrap_or(""), now(&j)?),
                "tick" => s.tick(now(&j)?),
                "rotate" => s.rotate(now(&j)?),
                "close" => s.close(now(&j)?),
                "authority" => json!({"held": s.holds_authority()}),
                "set_epoch" => {
                    s.set_epoch(u32::from_str_radix(j["epoch"].as_str().unwrap_or(""), 16).map_err(|e| e.to_string())?);
                    json!({})
                }
                "set_counter" => {
                    s.set_lreq_counter(u64::from_str_radix(j["counter"].as_str().unwrap_or(""), 16).map_err(|e| e.to_string())?);
                    json!({})
                }
                "state" => {
                    let mut st = s.state();
                    st["decaps"] = json!(decaps.get());
                    st
                }
                _ => return Err(format!("unknown op {op}")),
            })
        })();
        println!("{}", reply.unwrap_or_else(|e| json!({"error": e})));
    }
}
