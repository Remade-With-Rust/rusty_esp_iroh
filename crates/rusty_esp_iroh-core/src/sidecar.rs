//! `mata-oem-sidecar/rpc/1` and `_mata-oem-sidecar._tcp.local.`: the home
//! computer's **existing** contract for a maker's box, answered by a Janus
//! device so it shows up in the owner app on day one with no home-computer
//! change. Shapes and field names follow `mata-oem-sidecar`
//! (`hardware-deployer-core::wire`, `hardware-deployer-api::{rpc, mesh}`) and
//! what `home-computer-pair-client::discovery` reads back.
//!
//! What a Janus device answers: `ping`, `catalog`, `status` (public: a device
//! has nothing secret in its status), and two Janus ops the sidecar does not
//! have — `janusManifest` (the signed capability manifest) and `janusTicket`
//! (the rendezvous ticket). Everything else is `unknown op`, in the sidecar's
//! own words.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::rpc::NeighbourInfo;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// mDNS service type (the pair client browses for it).
pub const SERVICE_TYPE: &str = "_mata-oem-sidecar._tcp.local.";
/// Port the sidecar publishes; a Janus device publishes its iroh UDP port instead.
pub const DEFAULT_PORT: u16 = 4243;
/// TXT `protocol=`.
pub const MDNS_PROTOCOL: &str = "1";
/// TXT `kind=`; what makes the pair client render it as an OEM box.
pub const TXT_KIND: &str = "oem_sidecar";
/// The `ping` reply body.
pub const PING_REPLY: &str = "mata-oem-sidecar-ok";
/// The ALPN label as the TXT record spells it.
pub const ALPN_LABEL: &str = "mata-oem-sidecar/rpc/1";

/// Pair state wire tags (`hardware-deployer-core::PairState::wire_tag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairState {
    /// Not yet adopted: `open`.
    Open,
    /// Adopted: `paired`.
    Paired,
}

impl PairState {
    /// The TXT / JSON tag.
    #[must_use]
    pub const fn wire_tag(self) -> &'static str {
        match self {
            PairState::Open => "open",
            PairState::Paired => "paired",
        }
    }
}

/// Provenance tier wire tags (`ProvenanceTier::wire_tag`): `r` / `c` / `b`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// Reference (key never leaves silicon).
    Reference,
    /// Certified (maker manifest verifies).
    Certified,
    /// Best effort / bring-your-own.
    BestEffort,
}

impl Tier {
    /// The TXT / JSON tag.
    #[must_use]
    pub const fn wire_tag(self) -> &'static str {
        match self {
            Tier::Reference => "r",
            Tier::Certified => "c",
            Tier::BestEffort => "b",
        }
    }
}

/// What the device advertises and answers about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceInfo<'a> {
    /// The device DID.
    pub did: &'a str,
    /// `model=` — `janus/<kind>`, e.g. `janus/camera`.
    pub model: &'a str,
    /// `box_device_id=` — the pair client parses this as a UUID; give it one
    /// (derive it from the DID: [`device_uuid`]).
    pub box_device_id: &'a str,
    /// Adopted or not.
    pub pair_state: PairState,
    /// Provenance tier.
    pub tier: Tier,
    /// The maker's DID when the maker manifest is present.
    pub maker_did: Option<&'a str>,
    /// Firmware identifier for `version=`.
    pub fw: &'a str,
    /// The iroh endpoint id (base32 as iroh prints it) when the endpoint is up.
    pub iroh_node_id: Option<&'a str>,
    /// Direct `ip:port` strings.
    pub direct_addrs: &'a [&'a str],
    /// Relay URLs.
    pub relay_urls: &'a [&'a str],
    /// Boots the device has counted, when it keeps a record.
    pub boots: Option<u32>,
    /// Boots that followed a failure, when it keeps a record.
    pub crashes: Option<u32>,
    /// Why the current boot happened, as the device names it.
    pub last_reset: Option<&'a str>,
}

/// A UUID-shaped string derived from a DID so `box_device_id` parses on the
/// pair client: the first 16 bytes of SHA-256(did), version nibble 4.
#[must_use]
pub fn device_uuid(did: &str) -> String {
    let h = rusty_esp_mid_core::sha256(did.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex(&b[0..4]),
        hex(&b[4..6]),
        hex(&b[6..8]),
        hex(&b[8..10]),
        hex(&b[10..16])
    )
}

/// The TXT record, key by key, as `hardware-deployer-api::mesh::mesh_txt`
/// builds it, plus `did=`.
#[must_use]
pub fn txt_record(info: &DeviceInfo<'_>) -> Vec<(String, String)> {
    let mut txt: Vec<(String, String)> = Vec::new();
    let mut put = |k: &str, v: String| txt.push((k.to_string(), v));
    put("version", info.fw.to_string());
    put("protocol", MDNS_PROTOCOL.to_string());
    put("kind", TXT_KIND.to_string());
    put("sku", "best_effort".to_string());
    put("tier", info.tier.wire_tag().to_string());
    put("capability", "mesh+radio".to_string());
    put("pair_state", info.pair_state.wire_tag().to_string());
    put("box_device_id", info.box_device_id.to_string());
    put("iroh_alpns", ALPN_LABEL.to_string());
    match info.iroh_node_id {
        Some(id) if !id.is_empty() => {
            put("iroh_node_id", id.to_string());
            put("iroh_endpoint", "up".to_string());
            if !info.direct_addrs.is_empty() {
                put("iroh_direct", info.direct_addrs.join(","));
            }
            if !info.relay_urls.is_empty() {
                put("iroh_relay", info.relay_urls.join(","));
            }
        }
        _ => put("iroh_endpoint", "down".to_string()),
    }
    if let Some(m) = info.maker_did {
        put("maker_did", m.to_string());
    }
    // A device that keeps restarting says so where a home computer looks.
    if let Some(b) = info.boots {
        put("boots", b.to_string());
    }
    if let Some(c) = info.crashes {
        put("crashes", c.to_string());
    }
    if let Some(r) = info.last_reset {
        put("last_reset", r.to_string());
    }
    put("model", info.model.to_string());
    put("did", info.did.to_string());
    txt
}

/// The request the sidecar accepts (`hardware-deployer-api::rpc::RpcRequest`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RpcRequest {
    /// The operation.
    pub op: String,
    /// Sign-in token (unused by a device).
    #[serde(default)]
    pub jwt: Option<String>,
    /// Sign-in nonce (unused by a device).
    #[serde(default)]
    pub nonce: Option<String>,
    /// Sign-in audience (unused by a device).
    #[serde(default)]
    pub audience: Option<String>,
    /// Session ticket (unused by a device).
    #[serde(default)]
    pub authorization: Option<String>,
    /// Seed sign-in (never honoured by a device).
    #[serde(default)]
    pub seed: Option<String>,
    /// Device id override (unused).
    #[serde(default)]
    pub device_id: Option<String>,
}

/// The reply shape (`hardware-deployer-api::rpc::RpcReply`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcReply {
    /// Success flag.
    pub ok: bool,
    /// Result body on success.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub body: Option<Value>,
    /// Message on failure.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<String>,
}

impl RpcReply {
    /// A success on the wire, `body` written as it is walked.
    fn ok(body: impl Serialize) -> Vec<u8> {
        #[derive(Serialize)]
        struct Success<B> {
            ok: bool,
            body: B,
        }
        encode(&Success { ok: true, body })
    }
    /// A failure on the wire.
    fn err(msg: String) -> Vec<u8> {
        encode(&RpcReply {
            ok: false,
            body: None,
            error: Some(msg),
        })
    }
}

fn encode(reply: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(reply)
        .unwrap_or_else(|_| br#"{"ok":false,"error":"serialize RpcReply"}"#.to_vec())
}

/// The ops a Janus device answers, in the sidecar's catalog shape.
#[must_use]
pub fn catalog() -> Value {
    serde_json::to_value(CATALOG).unwrap_or_default()
}

const fn op(
    service: &'static str,
    method: &'static str,
    path: &'static str,
    name: &'static str,
) -> body::Op {
    body::Op {
        backing: "rusty_esp_iroh",
        capability: "",
        method,
        name,
        path,
        service,
        status: "available",
    }
}

static CATALOG: &[body::Op] = &[
    op("health", "GET", "/v1/ping", "ping"),
    op("catalog", "GET", "/v1/catalog", "catalog"),
    op("status", "GET", "/v1/status", "status"),
    op("janus", "GET", "/v1/janus/manifest", "janusManifest"),
    op("janus", "GET", "/v1/janus/ticket", "janusTicket"),
    op("janus", "GET", "/v1/janus/neighbours", "janusNeighbours"),
];

/// The `domain` of a signed manifest, as the replies spell it.
const MANIFEST_DOMAIN: &str = "janus-manifest-v1";

/// Two lowercase digits a byte, in one allocation of the right size.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.extend_from_slice(&[DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]]);
    }
    // digits only: this cannot fail
    String::from_utf8(out).unwrap_or_default()
}

/// Answer one sidecar request. `manifest` is the encoded capability manifest
/// with its device signature; `ticket_text` the current `janus1…` ticket.
#[must_use]
pub fn handle(
    request_bytes: &[u8],
    info: &DeviceInfo<'_>,
    manifest: Option<(&[u8], &[u8; 64])>,
    ticket_text: Option<&str>,
    neighbours: &[NeighbourInfo],
) -> Vec<u8> {
    handle_with(request_bytes, info, manifest, ticket_text, || neighbours)
}

/// [`handle`], the neighbour table asked for only by the op that lists it:
/// a bridge copies every manifest it holds to make one, and a home computer
/// mostly asks for `status`.
#[must_use]
pub fn handle_with<N: AsRef<[NeighbourInfo]>>(
    request_bytes: &[u8],
    info: &DeviceInfo<'_>,
    manifest: Option<(&[u8], &[u8; 64])>,
    ticket_text: Option<&str>,
    neighbours: impl FnOnce() -> N,
) -> Vec<u8> {
    match serde_json::from_slice::<RpcRequest>(request_bytes) {
        Ok(req) => dispatch(&req, info, manifest, ticket_text, neighbours),
        Err(e) => RpcReply::err(format!("malformed RpcRequest: {e}")),
    }
}

fn dispatch<N: AsRef<[NeighbourInfo]>>(
    req: &RpcRequest,
    info: &DeviceInfo<'_>,
    manifest: Option<(&[u8], &[u8; 64])>,
    ticket_text: Option<&str>,
    neighbours: impl FnOnce() -> N,
) -> Vec<u8> {
    match req.op.as_str() {
        "ping" => RpcReply::ok(body::Ping { ping: PING_REPLY }),
        "catalog" => RpcReply::ok(CATALOG),
        "status" => RpcReply::ok(body::Status {
            bind: "iroh",
            boots: info.boots,
            capability: body::Capability {
                gpu: false,
                mesh: true,
                radio: true,
                storage: false,
            },
            crashes: info.crashes,
            did: info.did,
            last_reset: info.last_reset,
            maker_did: info.maker_did,
            model: info.model,
            pair: info.pair_state.wire_tag(),
            provenance: info.tier.wire_tag(),
            service_type: SERVICE_TYPE,
        }),
        "janusManifest" => match manifest {
            Some((bytes, sig)) => RpcReply::ok(body::Manifest {
                did: info.did,
                domain: MANIFEST_DOMAIN,
                manifest_hex: hex(bytes),
                sig_hex: hex(sig),
            }),
            None => RpcReply::err("no manifest".to_string()),
        },
        "janusTicket" => match ticket_text {
            Some(ticket) => RpcReply::ok(body::Ticket {
                did: info.did,
                ticket,
            }),
            None => RpcReply::err("endpoint not up".to_string()),
        },
        // The devices a bridge fronts (N3): each with its own DID and its own
        // signed manifest, verbatim, so the home computer verifies the
        // neighbour rather than this node.
        "janusNeighbours" => RpcReply::ok(body::Neighbours {
            did: info.did,
            neighbours: body::Table(neighbours().as_ref()),
        }),
        other => RpcReply::err(format!("unknown op {other}")),
    }
}

/// The reply bodies, each written straight to the wire. A `serde_json` map
/// keeps its keys sorted, so the fields here are in alphabetical order and
/// the bytes are the ones the `json!` tree gave (the tests hold the tree).
mod body {
    use super::{MANIFEST_DOMAIN, NeighbourInfo, String, hex};
    use serde::{Serialize, Serializer};

    #[derive(Serialize)]
    pub struct Ping {
        pub ping: &'static str,
    }

    #[derive(Serialize)]
    pub struct Op {
        pub backing: &'static str,
        pub capability: &'static str,
        pub method: &'static str,
        pub name: &'static str,
        pub path: &'static str,
        pub service: &'static str,
        pub status: &'static str,
    }

    #[derive(Serialize)]
    pub struct Capability {
        pub gpu: bool,
        pub mesh: bool,
        pub radio: bool,
        pub storage: bool,
    }

    #[derive(Serialize)]
    pub struct Status<'a> {
        pub bind: &'static str,
        pub boots: Option<u32>,
        pub capability: Capability,
        pub crashes: Option<u32>,
        pub did: &'a str,
        pub last_reset: Option<&'a str>,
        pub maker_did: Option<&'a str>,
        pub model: &'a str,
        pub pair: &'static str,
        pub provenance: &'static str,
        pub service_type: &'static str,
    }

    #[derive(Serialize)]
    pub struct Manifest<'a> {
        pub did: &'a str,
        pub domain: &'static str,
        pub manifest_hex: String,
        pub sig_hex: String,
    }

    #[derive(Serialize)]
    pub struct Ticket<'a> {
        pub did: &'a str,
        pub ticket: &'a str,
    }

    #[derive(Serialize)]
    pub struct Neighbours<'a> {
        pub did: &'a str,
        pub neighbours: Table<'a>,
    }

    /// One row per neighbour, its hex made as the row is written.
    pub struct Table<'a>(pub &'a [NeighbourInfo]);

    impl Serialize for Table<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(self.0.iter().map(|n| Row {
                did: &n.did,
                domain: MANIFEST_DOMAIN,
                last_seen_ms: n.last_seen_us / 1000,
                manifest_hex: hex(&n.manifest),
                reach: &n.reach,
                sig_hex: hex(&n.sig),
            }))
        }
    }

    #[derive(Serialize)]
    struct Row<'a> {
        did: &'a str,
        domain: &'static str,
        last_seen_ms: u64,
        manifest_hex: String,
        reach: &'a str,
        sig_hex: String,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn info<'a>(addrs: &'a [&'a str]) -> DeviceInfo<'a> {
        DeviceInfo {
            did: "did:mata:z6MkDevice",
            model: "janus/camera",
            box_device_id: "1b4e28ba-2fa1-4d01-9a3e-0c3bb2e1c9f0",
            pair_state: PairState::Open,
            tier: Tier::BestEffort,
            maker_did: None,
            boots: None,
            crashes: None,
            last_reset: None,
            fw: "janus-mesh 0.1.0",
            iroh_node_id: Some("abc123"),
            direct_addrs: addrs,
            relay_urls: &[],
        }
    }

    #[test]
    fn txt_has_the_pair_client_fields() {
        let addrs = ["192.168.1.5:41641"];
        let txt = txt_record(&info(&addrs));
        let get = |k: &str| txt.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str());
        assert_eq!(get("kind"), Some("oem_sidecar"));
        assert_eq!(get("protocol"), Some("1"));
        assert_eq!(get("pair_state"), Some("open"));
        assert_eq!(get("tier"), Some("b"));
        assert_eq!(get("model"), Some("janus/camera"));
        assert_eq!(get("iroh_node_id"), Some("abc123"));
        assert_eq!(get("iroh_endpoint"), Some("up"));
        assert_eq!(get("iroh_direct"), Some("192.168.1.5:41641"));
        assert_eq!(get("iroh_alpns"), Some("mata-oem-sidecar/rpc/1"));
        assert_eq!(
            get("box_device_id"),
            Some("1b4e28ba-2fa1-4d01-9a3e-0c3bb2e1c9f0")
        );
        let down = DeviceInfo {
            iroh_node_id: None,
            ..info(&addrs)
        };
        let txt2 = txt_record(&down);
        assert!(
            txt2.iter()
                .any(|(k, v)| k == "iroh_endpoint" && v == "down")
        );
        assert!(!txt2.iter().any(|(k, _)| k == "iroh_node_id"));
    }

    #[test]
    fn hex_is_what_the_formatter_writes() {
        let all: Vec<u8> = (0..=255).chain([0, 0xFF, 0x0A]).collect();
        for n in [0, 1, 2, 16, all.len()] {
            let want: String = all[..n].iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex(&all[..n]), want);
        }
    }

    #[test]
    fn device_uuid_is_a_v4_shaped_uuid() {
        let u = device_uuid("did:mata:z6MkDevice");
        assert_eq!(u.len(), 36);
        let parts: Vec<&str> = u.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(parts[2].starts_with('4'));
        assert!(matches!(parts[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'));
        assert_eq!(u, device_uuid("did:mata:z6MkDevice"));
        assert_ne!(u, device_uuid("did:mata:other"));
    }

    /// The replies as they were built first: a `Value` tree per answer.
    fn by_tree(
        request_bytes: &[u8],
        info: &DeviceInfo<'_>,
        manifest: Option<(&[u8], &[u8; 64])>,
        ticket_text: Option<&str>,
        neighbours: &[NeighbourInfo],
    ) -> Vec<u8> {
        let ok = |body: Value| RpcReply {
            ok: true,
            body: Some(body),
            error: None,
        };
        let err = |msg: String| RpcReply {
            ok: false,
            body: None,
            error: Some(msg),
        };
        let reply = match serde_json::from_slice::<RpcRequest>(request_bytes) {
            Err(e) => err(format!("malformed RpcRequest: {e}")),
            Ok(req) => dispatch_tree(&req, info, manifest, ticket_text, neighbours, ok, err),
        };
        serde_json::to_vec(&reply).unwrap()
    }

    fn dispatch_tree(
        req: &RpcRequest,
        info: &DeviceInfo<'_>,
        manifest: Option<(&[u8], &[u8; 64])>,
        ticket_text: Option<&str>,
        neighbours: &[NeighbourInfo],
        ok: impl Fn(Value) -> RpcReply,
        err: impl Fn(String) -> RpcReply,
    ) -> RpcReply {
        match req.op.as_str() {
            "ping" => ok(json!({ "ping": PING_REPLY })),
            "catalog" => ok(catalog_tree()),
            "status" => ok(json!({
                "pair": info.pair_state.wire_tag(),
                "provenance": info.tier.wire_tag(),
                "capability": { "storage": false, "mesh": true, "gpu": false, "radio": true },
                "maker_did": info.maker_did,
                "boots": info.boots,
                "crashes": info.crashes,
                "last_reset": info.last_reset,
                "model": info.model,
                "service_type": SERVICE_TYPE,
                "bind": "iroh",
                "did": info.did,
            })),
            "janusManifest" => match manifest {
                Some((bytes, sig)) => ok(json!({
                    "did": info.did,
                    "manifest_hex": hex(bytes),
                    "sig_hex": hex(sig),
                    "domain": "janus-manifest-v1",
                })),
                None => err("no manifest".to_string()),
            },
            "janusTicket" => match ticket_text {
                Some(t) => ok(json!({ "ticket": t, "did": info.did })),
                None => err("endpoint not up".to_string()),
            },
            // The devices a bridge fronts (N3): each with its own DID and its own
            // signed manifest, verbatim, so the home computer verifies the
            // neighbour rather than this node.
            "janusNeighbours" => ok(json!({
                "did": info.did,
                "neighbours": neighbours
                    .iter()
                    .map(|n| json!({
                        "did": n.did,
                        "reach": n.reach,
                        "manifest_hex": hex(&n.manifest),
                        "sig_hex": hex(&n.sig),
                        "domain": "janus-manifest-v1",
                        "last_seen_ms": n.last_seen_us / 1000,
                    }))
                    .collect::<Vec<_>>(),
            })),
            other => err(format!("unknown op {other}")),
        }
    }

    fn catalog_tree() -> Value {
        let op = |service: &str, method: &str, path: &str, name: &str| {
            json!({
                "service": service, "method": method, "path": path, "capability": "",
                "status": "available", "backing": "rusty_esp_iroh", "name": name
            })
        };
        json!([
            op("health", "GET", "/v1/ping", "ping"),
            op("catalog", "GET", "/v1/catalog", "catalog"),
            op("status", "GET", "/v1/status", "status"),
            op("janus", "GET", "/v1/janus/manifest", "janusManifest"),
            op("janus", "GET", "/v1/janus/ticket", "janusTicket"),
            op("janus", "GET", "/v1/janus/neighbours", "janusNeighbours"),
        ])
    }

    #[test]
    fn every_reply_is_the_bytes_of_the_tree() {
        assert_eq!(catalog(), catalog_tree());
        let addrs = ["192.168.1.5:41641"];
        let plain = info(&addrs);
        let odd = DeviceInfo {
            did: "did:mata:\"quoted\"\\\n\u{1}é漢",
            model: "",
            pair_state: PairState::Paired,
            tier: Tier::Certified,
            maker_did: Some("did:mata:maker"),
            boots: Some(u32::MAX),
            crashes: Some(0),
            last_reset: Some("panic\t/"),
            ..plain
        };
        let neighbours: Vec<NeighbourInfo> = (0..5u8)
            .map(|i| NeighbourInfo {
                did: format!("did:mata:n{i}\""),
                reach: String::from(if i == 0 { "" } else { "espnow" }),
                manifest: (0..i * 50).collect(),
                sig: alloc::vec![i; usize::from(i) * 16],
                last_seen_us: u64::MAX >> (i * 13),
            })
            .collect();
        let sig = [0xC3u8; 64];
        let ops = [
            "ping",
            "catalog",
            "status",
            "janusManifest",
            "janusTicket",
            "janusNeighbours",
            "nope \\\"é",
            "",
        ];
        let mut requests: Vec<String> = ops
            .iter()
            .map(|op| json!({ "op": op }).to_string())
            .collect();
        requests.extend(
            [
                "",
                "not json",
                "{}",
                "[]",
                r#"{"op":7}"#,
                r#"{"op":"ping"} x"#,
                r#"{"op":"status","jwt":null,"other":[1]}"#,
            ]
            .map(String::from),
        );
        for request in &requests {
            for i in [&plain, &odd] {
                for m in [None, Some((&[0u8, 1, 0xFE][..], &sig))] {
                    for t in [None, Some("janus1abc")] {
                        for n in [&neighbours[..0], &neighbours[..]] {
                            let got = handle(request.as_bytes(), i, m, t, n);
                            let want = by_tree(request.as_bytes(), i, m, t, n);
                            assert_eq!(
                                core::str::from_utf8(&got).unwrap(),
                                core::str::from_utf8(&want).unwrap()
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_neighbour_table_is_made_for_its_own_op_only() {
        let addrs: [&str; 0] = [];
        let i = info(&addrs);
        let table = [NeighbourInfo {
            did: String::from("did:mata:n"),
            reach: String::from("lora"),
            manifest: alloc::vec![1, 2, 3],
            sig: alloc::vec![9; 64],
            last_seen_us: 5_000,
        }];
        for (request, want) in [
            (r#"{"op":"ping"}"#, 0),
            (r#"{"op":"status"}"#, 0),
            (r#"{"op":"catalog"}"#, 0),
            (r#"{"op":"janusManifest"}"#, 0),
            (r#"{"op":"janusTicket"}"#, 0),
            (r#"{"op":"janusNeighbours"}"#, 1),
            (r#"{"op":"nope"}"#, 0),
            ("not json", 0),
        ] {
            let mut made = 0;
            let got = handle_with(request.as_bytes(), &i, None, Some("t"), || {
                made += 1;
                table.to_vec()
            });
            assert_eq!(made, want, "{request}");
            assert_eq!(got, handle(request.as_bytes(), &i, None, Some("t"), &table));
        }
    }

    #[test]
    fn answers_ping_catalog_status_and_janus_ops() {
        let addrs: [&str; 0] = [];
        let i = info(&addrs);
        let sig = [7u8; 64];
        let reply = |req: &str| -> RpcReply {
            serde_json::from_slice(&handle(
                req.as_bytes(),
                &i,
                Some((&[1, 2, 3], &sig)),
                Some("janus1abc"),
                &[],
            ))
            .unwrap()
        };
        let p = reply(r#"{"op":"ping"}"#);
        assert!(p.ok);
        assert_eq!(p.body.unwrap()["ping"], PING_REPLY);
        let c = reply(r#"{"op":"catalog"}"#);
        assert_eq!(c.body.unwrap().as_array().unwrap().len(), 6);
        let s = reply(r#"{"op":"status","authorization":"ignored"}"#);
        let body = s.body.unwrap();
        assert_eq!(body["pair"], "open");
        assert_eq!(body["capability"]["mesh"], true);
        assert_eq!(body["model"], "janus/camera");
        let m = reply(r#"{"op":"janusManifest"}"#);
        assert_eq!(m.body.unwrap()["manifest_hex"], "010203");
        let t = reply(r#"{"op":"janusTicket"}"#);
        assert_eq!(t.body.unwrap()["ticket"], "janus1abc");
        let u = reply(r#"{"op":"signin","seed":"x"}"#);
        assert!(!u.ok);
        assert_eq!(u.error.unwrap(), "unknown op signin");
        let bad: RpcReply =
            serde_json::from_slice(&handle(b"not json", &i, None, None, &[])).unwrap();
        assert!(!bad.ok);
        assert!(bad.error.unwrap().starts_with("malformed RpcRequest"));
    }
}
