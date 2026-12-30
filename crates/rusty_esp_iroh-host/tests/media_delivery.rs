//! What a media subscription owes its two ends: every packet arrives,
//! whichever is the last.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::EndpointAddr;
use rusty_esp_iroh_core::esp_core::capability::{Chip, Manifest};
use rusty_esp_iroh_core::esp_core::hal::host::{InsecureTestRng, MemoryKv};
use rusty_esp_iroh_core::media::{FLAG_KEY, PacketHeader, Subscribe};
use rusty_esp_iroh_host::client::endpoint_addr;
use rusty_esp_iroh_host::{Client, MediaSource, Node, NodeConfig, NodeIdentity};

/// Packets of the given sizes back to back, then the end after `linger`.
struct Burst {
    sizes: Vec<usize>,
    next: usize,
    linger: Duration,
}

impl MediaSource for Burst {
    fn next_packet(&mut self) -> Option<(PacketHeader, Vec<u8>)> {
        let Some(&size) = self.sizes.get(self.next) else {
            std::thread::sleep(self.linger);
            return None;
        };
        let seq = self.next as u32;
        self.next += 1;
        let header = PacketHeader {
            seq,
            timestamp_us: u64::from(seq),
            codec: *b"test",
            flags: FLAG_KEY,
            len: size as u32,
        };
        Some((header, vec![seq as u8; size]))
    }
    fn interval(&self) -> Duration {
        Duration::ZERO
    }
}

const ANY: Subscribe = Subscribe {
    codec: *b"any ",
    max_fps: 0,
    max_kbps: 0,
};

async fn node_with(sizes: Vec<usize>, linger: Duration) -> (Node, EndpointAddr) {
    let mut kv = MemoryKv::new();
    let mut rng = InsecureTestRng::seeded(0xC0FFEE);
    let identity = NodeIdentity::load_or_create(&mut kv, &mut rng, "janus").unwrap();
    let manifest = Manifest {
        model: "janus/test-node",
        firmware: "0.1.0-test",
        chip: Chip::Esp32S3,
        declared: &[],
    };
    let media = Arc::new(move |_: &Subscribe| -> Box<dyn MediaSource> {
        Box::new(Burst {
            sizes: sizes.clone(),
            next: 0,
            linger,
        })
    });
    let node = Node::bind(
        identity,
        Box::new(kv),
        &manifest,
        Some(media),
        NodeConfig::default(),
    )
    .await
    .unwrap();
    let ticket = node.refresh_ticket(&[IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let addr = endpoint_addr(&ticket).unwrap();
    (node, addr)
}

/// A source that ends has still sent its last frames.
#[tokio::test(flavor = "current_thread")]
async fn the_last_packets_of_a_source_that_ends_arrive() {
    for sizes in [vec![40_000; 4], vec![900; 4]] {
        let (node, addr) = node_with(sizes, Duration::ZERO).await;
        let client = Client::bind(None, None, false).await.unwrap();
        for round in 0..5 {
            let started = Instant::now();
            let seen = client
                .subscribe(&addr, &ANY, u64::MAX, Duration::from_secs(20), |h, p| {
                    assert_eq!(p.len(), h.len as usize);
                })
                .await
                .unwrap();
            assert_eq!((seen.received, seen.lost), (4, 0), "round {round}");
            // and the subscriber learns of the end from the node
            assert!(started.elapsed() < Duration::from_secs(15));
        }
        client.close().await;
        node.shutdown().await;
    }
}
