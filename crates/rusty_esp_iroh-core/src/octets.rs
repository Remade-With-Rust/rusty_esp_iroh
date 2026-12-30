//! `Vec<u8>` fields as one byte string: `#[serde(with = "crate::octets")]`.
//!
//! serde sees a `Vec<u8>` as a sequence of numbers and walks it one element
//! at a time. postcard writes a sequence of `u8` and a byte string the same
//! way (a varint length, then the bytes), so on the wire nothing changes and
//! a signature or a manifest moves as a block. A format people read (the
//! `.jota` JSON of an [`OtaManifest`](crate::ota::OtaManifest)) keeps the
//! sequence, and accepts only that.

use alloc::vec::Vec;
use core::fmt;

use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub(crate) fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if s.is_human_readable() {
        v.serialize(s)
    } else {
        s.serialize_bytes(v)
    }
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    if d.is_human_readable() {
        Vec::deserialize(d)
    } else {
        d.deserialize_byte_buf(Octets)
    }
}

struct Octets;

impl<'de> Visitor<'de> for Octets {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bytes")
    }

    fn visit_bytes<E>(self, v: &[u8]) -> Result<Vec<u8>, E> {
        Ok(v.to_vec())
    }

    fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
        Ok(v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
        let mut v = Vec::new();
        while let Some(b) = seq.next_element()? {
            v.push(b);
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;

    /// The same shape with and without the attribute.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Plain {
        a: Vec<u8>,
        s: String,
        e: PlainEnum,
    }
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    enum PlainEnum {
        One(Vec<u8>),
        Two { x: u32, b: Vec<u8> },
    }
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Block {
        #[serde(with = "crate::octets")]
        a: Vec<u8>,
        s: String,
        e: BlockEnum,
    }
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    enum BlockEnum {
        One(#[serde(with = "crate::octets")] Vec<u8>),
        Two {
            x: u32,
            #[serde(with = "crate::octets")]
            b: Vec<u8>,
        },
    }

    fn pair(n: usize, one: bool) -> (Plain, Block) {
        let v: Vec<u8> = (0..n).map(|i| (i * 29 + 200) as u8).collect();
        let s = String::from("é");
        let (p, b) = if one {
            (PlainEnum::One(v.clone()), BlockEnum::One(v.clone()))
        } else {
            let (x, b) = (300, v.clone());
            (PlainEnum::Two { x, b }, BlockEnum::Two { x, b: v.clone() })
        };
        (
            Plain {
                a: v.clone(),
                s: s.clone(),
                e: p,
            },
            Block { a: v, s, e: b },
        )
    }

    /// Both read `bytes` alike: refused by both, or the same value.
    fn same(bytes: &[u8]) {
        let p = postcard::from_bytes::<Plain>(bytes);
        let b = postcard::from_bytes::<Block>(bytes);
        assert_eq!(p.is_ok(), b.is_ok(), "{bytes:02x?}");
        if let (Ok(p), Ok(b)) = (p, b) {
            assert_eq!(
                postcard::to_allocvec(&p).unwrap(),
                postcard::to_allocvec(&b).unwrap()
            );
        }
    }

    #[test]
    fn postcard_writes_and_reads_the_same_bytes() {
        for n in [0usize, 1, 64, 127, 128, 300, 20_000] {
            for one in [true, false] {
                let (p, b) = pair(n, one);
                let wire = postcard::to_allocvec(&p).unwrap();
                assert_eq!(postcard::to_allocvec(&b).unwrap(), wire);
                assert_eq!(postcard::from_bytes::<Block>(&wire).unwrap(), b);
                if n <= 128 {
                    for cut in 0..wire.len() {
                        same(&wire[..cut]);
                    }
                }
            }
        }
    }

    #[test]
    fn damaged_and_hostile_bytes_get_the_same_verdict() {
        let mut x = 7u64;
        let mut rnd = |m: usize| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (x >> 35) as usize % m
        };
        for i in 0..20_000 {
            let (p, _) = pair(rnd(200), i % 2 == 0);
            let mut wire = postcard::to_allocvec(&p).unwrap();
            for _ in 0..=rnd(3) {
                let at = rnd(wire.len());
                wire[at] = rnd(256) as u8;
            }
            same(&wire);
            let noise: Vec<u8> = (0..rnd(40)).map(|_| rnd(256) as u8).collect();
            same(&noise);
        }
        // a length nothing could satisfy, and one that does not fit a usize
        same(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 1, 2]);
        same(&[0xFF; 12]);
    }

    #[test]
    fn json_keeps_the_sequence_and_refuses_a_string() {
        let (p, b) = pair(5, true);
        let text = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::to_string(&b).unwrap(), text);
        assert_eq!(serde_json::from_str::<Block>(&text).unwrap(), b);
        let odd = r#"{"a":"abc","s":"","e":{"One":[]}}"#;
        assert!(serde_json::from_str::<Plain>(odd).is_err());
        assert!(serde_json::from_str::<Block>(odd).is_err());
        assert_eq!(vec![1u8], [1]);
    }
}
