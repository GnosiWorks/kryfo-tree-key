#![allow(dead_code)]
pub mod fixture;
pub mod parts_world;

use serde_json::Value;
use std::path::PathBuf;

pub fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

pub fn load(name: &str) -> Value {
    let p = vectors_dir().join(name);
    serde_json::from_str(&std::fs::read_to_string(&p).expect("vector file")).expect("json")
}

pub fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

pub fn a32(v: &Value) -> [u8; 32] {
    hx(v).try_into().expect("32 bytes")
}

pub fn a64(v: &Value) -> [u8; 64] {
    hx(v).try_into().expect("64 bytes")
}

pub fn seq<const N: usize>(start: u8) -> [u8; N] {
    let mut a = [0u8; N];
    for (i, x) in a.iter_mut().enumerate() {
        *x = start.wrapping_add(i as u8);
    }
    a
}

#[derive(Clone)]
pub struct V {
    pub v2: Value,
    pub v3: Value,
    pub v4: Value,
    pub v5: Value,
    pub v6: Value,
    pub v7: Value,
    pub v8: Value,
    pub v9: Value,
}

/// changes every value in a vector: hex strings in their last digit, other strings, numbers and bools too
fn poison(x: &mut Value) {
    match x {
        Value::String(s) => {
            let hexish = !s.is_empty() && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit());
            if hexish {
                let last = s.pop().unwrap();
                s.push(if last == '0' { '1' } else { '0' });
            } else {
                s.push('x');
            }
        }
        Value::Number(n) => {
            *x = match n.as_u64() {
                Some(u) => Value::from(u + 1),
                None => Value::from(n.as_f64().unwrap_or(0.0) + 1.0),
            }
        }
        Value::Bool(b) => *b = !*b,
        Value::Array(a) => a.iter_mut().for_each(poison),
        Value::Object(o) => o.values_mut().for_each(poison),
        Value::Null => *x = Value::Bool(true),
    }
}

/// a refusal vector's bytes and error name are poisoned so that a dropped compare shows: the refused bytes
/// become the valid ones and back, and the error becomes another error the parsers name
fn swap_refusal(x: &mut Value, key: &str, ptr: &str) -> bool {
    if key != "refusals_noncanonical" {
        return false;
    }
    let Some((at, leaf)) = ptr.rsplit_once('/') else {
        return false;
    };
    let other = match leaf {
        "refused" => x.pointer(&format!("{at}/valid")).cloned(),
        "valid" => x.pointer(&format!("{at}/refused")).cloned(),
        "error" => x
            .pointer(ptr)
            .map(|e| Value::from(if e == "Version" { "Reserved" } else { "Version" })),
        _ => None,
    };
    match other {
        Some(o) => {
            *x.pointer_mut(ptr).expect("leaf") = o;
            true
        }
        None => false,
    }
}

impl V {
    pub fn new() -> Self {
        V {
            v2: load("vectors-0.2.json"),
            v3: load("vectors-0.3.json"),
            v4: load("vectors-0.4.json"),
            v5: load("vectors-0.5.json"),
            v6: load("vectors-0.6.json"),
            v7: load("vectors-0.7.json"),
            v8: load("vectors-0.8.json"),
            v9: load("vectors-0.9.json"),
        }
    }

    pub fn files(&self) -> [(u8, &Value); 8] {
        [
            (2, &self.v2),
            (3, &self.v3),
            (4, &self.v4),
            (5, &self.v5),
            (6, &self.v6),
            (7, &self.v7),
            (8, &self.v8),
            (9, &self.v9),
        ]
    }

    /// the vectors with one key changed (every value in it) or removed
    pub fn poisoned(file: u8, key: &str, remove: bool) -> Self {
        let mut v = V::new();
        let f = match file {
            2 => &mut v.v2,
            3 => &mut v.v3,
            4 => &mut v.v4,
            5 => &mut v.v5,
            6 => &mut v.v6,
            7 => &mut v.v7,
            8 => &mut v.v8,
            _ => &mut v.v9,
        };
        let x = &mut f[key]["value"];
        assert!(!x.is_null(), "no vector {file}:{key}");
        if remove {
            *x = Value::Null;
        } else {
            poison(x);
        }
        v
    }

    fn file(&self, file: u8) -> &Value {
        match file {
            2 => &self.v2,
            3 => &self.v3,
            4 => &self.v4,
            5 => &self.v5,
            6 => &self.v6,
            7 => &self.v7,
            8 => &self.v8,
            _ => &self.v9,
        }
    }

    /// JSON pointers of every leaf of one vector's value
    pub fn leaves(&self, file: u8, key: &str) -> Vec<String> {
        fn walk(x: &Value, at: String, out: &mut Vec<String>) {
            match x {
                Value::Array(a) => a
                    .iter()
                    .enumerate()
                    .for_each(|(i, y)| walk(y, format!("{at}/{i}"), out)),
                Value::Object(o) => o.iter().for_each(|(k, y)| {
                    walk(
                        y,
                        format!("{at}/{}", k.replace('~', "~0").replace('/', "~1")),
                        out,
                    )
                }),
                _ => out.push(at),
            }
        }
        let mut out = Vec::new();
        walk(&self.file(file)[key]["value"], String::new(), &mut out);
        out
    }

    /// a copy with one leaf of one vector changed. A leaf of one held set runs that set alone, a held
    /// object the sets that hold it: the sets are independent, and the rest only cost time
    pub fn poisoned_leaf(&self, file: u8, key: &str, ptr: &str) -> Self {
        let mut v = self.clone();
        let f = match file {
            2 => &mut v.v2,
            3 => &mut v.v3,
            4 => &mut v.v4,
            5 => &mut v.v5,
            6 => &mut v.v6,
            7 => &mut v.v7,
            8 => &mut v.v8,
            _ => &mut v.v9,
        };
        let x = &mut f[key]["value"];
        if !swap_refusal(x, key, ptr) {
            poison(x.pointer_mut(ptr).expect("leaf"));
        }
        if x["sets"].is_array() && x["objects"].is_object() {
            let steps: Vec<&str> = ptr.split('/').collect();
            let keep: Option<Vec<usize>> = match steps.as_slice() {
                ["", "sets", i, ..] => i.parse().ok().map(|i| vec![i]),
                ["", "objects", id] => Some(
                    x["sets"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .enumerate()
                        .filter(|(_, s)| s["objects"].as_array().unwrap().iter().any(|o| o == id))
                        .map(|(i, _)| i)
                        .collect(),
                ),
                _ => None,
            };
            if let Some(keep) = keep {
                let sets = x["sets"].as_array_mut().unwrap();
                let mut i = 0;
                sets.retain(|_| {
                    i += 1;
                    keep.contains(&(i - 1))
                });
            }
        }
        v
    }

    pub fn two(&self, k: &str) -> &Value {
        &self.v2[k]["value"]
    }

    pub fn three(&self, k: &str) -> &Value {
        &self.v3[k]["value"]
    }

    pub fn four(&self, k: &str) -> &Value {
        &self.v4[k]["value"]
    }

    pub fn five(&self, k: &str) -> &Value {
        &self.v5[k]["value"]
    }

    pub fn six(&self, k: &str) -> &Value {
        &self.v6[k]["value"]
    }

    pub fn seven(&self, k: &str) -> &Value {
        &self.v7[k]["value"]
    }

    pub fn eight(&self, k: &str) -> &Value {
        &self.v8[k]["value"]
    }

    pub fn nine(&self, k: &str) -> &Value {
        &self.v9[k]["value"]
    }

    /// a vector by file number
    pub fn of(&self, file: u8, k: &str) -> &Value {
        &self.file(file)[k]["value"]
    }
}

pub const T1_TIME: u64 = 1_795_000_000;
pub const REQ_TIME: u64 = T1_TIME + 600;

/// header || body || signature || empty trailer
pub fn wire_of(header: &[u8], body: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut w = header.to_vec();
    w.extend_from_slice(body);
    w.extend_from_slice(sig);
    w.extend_from_slice(&[0, 0]);
    w
}
