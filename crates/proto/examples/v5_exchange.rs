//! The Rust side of the process exchange test: reads a JSON list on stdin, writes a JSON list on stdout.
//! `build`: [{kind, in}] -> [{out}] (hex of the frame, or {error}); `judge`: [case] -> [verdict].
//! Hybrid key exchange from fixed seeds: `kem-public`: [{x_seed, kem_seed}] -> [{x_pub, kem_ek}];
//! `kem-encap`: [{peer_x_pub, peer_ek, my_x_seed, m}] -> [{kct, m_ss, x_ss}];
//! `kem-decap`: [{x_seed, kem_seed, peer_x_pub, kct}] -> [{m_ss, x_ss}];
//! `kem-receive`: [{frame, x_seed, kem_seed, peer_x_pub, rx}] -> [{kct_used, m_ss, x_ss, verdict}].
//! A refused step answers {error}.
use erwinsbox_proto::v5;
use ml_kem::{Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport};
use serde_json::{json, Value};
use x25519_dalek::{PublicKey, StaticSecret};

fn bytes<const N: usize>(j: &Value, k: &str) -> [u8; N] {
    let v = v5::unhex(j[k].as_str().unwrap_or("")).expect("hex");
    <[u8; N]>::try_from(v.as_slice()).unwrap_or_else(|_| panic!("{k} is not {N} bytes"))
}

fn x_shared(seed: [u8; 32], peer: [u8; 32]) -> Result<String, String> {
    v5::x25519_shared(&seed, &peer).map(|b| v5::hex(&b))
}

/// The receiver of a Keys frame: the ciphertext comes from the item addressed to `rx.to`, is decapsulated, and the secrets go to the verifier.
fn receive(j: &Value) -> Result<Value, String> {
    let cn = v5::unwrap(&v5::unhex(j["frame"].as_str().unwrap_or("")).map_err(|_| "refuse:malformed".to_string())?)?;
    let frame = v5::parse_key(&cn)?;
    let to = v5::unhex(j["rx"]["to"].as_str().unwrap_or(""))?;
    let item = frame.items.iter().find(|i| i.to == to).ok_or("refuse:recipient")?;
    let dk = DecapsulationKey768::from_seed(bytes::<64>(j, "kem_seed").into());
    let m_ss = v5::hex(&dk.decapsulate_slice(&item.kct).map_err(|_| "refuse:malformed")?);
    let x_ss = x_shared(bytes(j, "x_seed"), bytes(j, "peer_x_pub"))?;
    let mut rx = j["rx"].clone();
    rx["x_ss"] = json!(x_ss);
    rx["m_ss"] = json!(m_ss);
    let verdict = v5::judge(&json!({"kind": "key", "rx": rx, "inner": j["frame"]}));
    Ok(json!({"kct_used": v5::hex(&item.kct), "m_ss": m_ss, "x_ss": x_ss, "verdict": verdict}))
}

fn kem(mode: &str, j: &Value) -> Result<Value, String> {
    Ok(match mode {
        "kem-public" => {
            let dk = DecapsulationKey768::from_seed(bytes::<64>(j, "kem_seed").into());
            json!({"x_pub": v5::hex(PublicKey::from(&StaticSecret::from(bytes::<32>(j, "x_seed"))).as_bytes()),
                   "kem_ek": v5::hex(&dk.encapsulation_key().to_bytes())})
        }
        "kem-encap" => {
            let raw = v5::unhex(j["peer_ek"].as_str().unwrap_or("")).expect("hex");
            let key = ml_kem::Key::<EncapsulationKey768>::try_from(raw.as_slice()).expect("key length");
            let ek = EncapsulationKey768::new(&key).expect("a valid encapsulation key");
            let (kct, ss) = ek.encapsulate_deterministic(&bytes::<32>(j, "m").into());
            json!({"kct": v5::hex(&kct), "m_ss": v5::hex(&ss), "x_ss": x_shared(bytes(j, "my_x_seed"), bytes(j, "peer_x_pub"))?})
        }
        "kem-receive" => receive(j)?,
        _ => {
            let dk = DecapsulationKey768::from_seed(bytes::<64>(j, "kem_seed").into());
            let kct = v5::unhex(j["kct"].as_str().unwrap_or("")).expect("hex");
            let ss = dk.decapsulate_slice(&kct).expect("a ciphertext of the right length");
            json!({"m_ss": v5::hex(&ss), "x_ss": x_shared(bytes(j, "x_seed"), bytes(j, "peer_x_pub"))?})
        }
    })
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let input: Value = serde_json::from_reader(std::io::stdin()).expect("stdin is JSON");
    let items = input.as_array().expect("a list");
    let out: Vec<Value> = match mode.as_str() {
        "build" => items
            .iter()
            .map(|j| match v5::build(j["kind"].as_str().unwrap_or(""), &j["in"]) {
                Ok(b) => json!({"out": v5::hex(&b)}),
                Err(e) => json!({"error": e}),
            })
            .collect(),
        "judge" => items.iter().map(|c| json!(v5::judge(c))).collect(),
        "kem-public" | "kem-encap" | "kem-decap" | "kem-receive" => items.iter().map(|j| kem(&mode, j).unwrap_or_else(|e| json!({"error": e}))).collect(),
        _ => {
            eprintln!("usage: v5_exchange build|judge");
            std::process::exit(2);
        }
    };
    println!("{}", Value::Array(out));
}
