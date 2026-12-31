//! What a media subscription owes its two ends: every packet arrives,
//! whatever its size and whichever is the last, and a node that stalls
//! cannot hold a subscriber past the time it gave.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use iroh::endpoint::{Connection, QuicTransportConfig, presets};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr};
use rusty_esp_iroh_core::alpn;
use rusty_esp_iroh_core::esp_core::capability::{Chip, Manifest};
use rusty_esp_iroh_core::esp_core::hal::host::{InsecureTestRng, MemoryKv};
use rusty_esp_iroh_core::media::{FLAG_KEY, HEADER_LEN, PacketHeader, Subscribe};
use rusty_esp_iroh_core::rpc;
use rusty_esp_iroh_host::client::endpoint_addr;
use rusty_esp_iroh_host::node::MediaFactory;
use rusty_esp_iroh_host::{Client, MediaSource, Node, NodeConfig, NodeIdentity, Polled};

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
    node_from(Arc::new(move |_: &Subscribe| -> Box<dyn MediaSource> {
        Box::new(Burst {
            sizes: sizes.clone(),
            next: 0,
            linger,
        })
    }))
    .await
}

async fn node_from(media: MediaFactory) -> (Node, EndpointAddr) {
    let mut kv = MemoryKv::new();
    let mut rng = InsecureTestRng::seeded(0xC0FFEE);
    let identity = NodeIdentity::load_or_create(&mut kv, &mut rng, "janus").unwrap();
    let manifest = Manifest {
        model: "janus/test-node",
        firmware: "0.1.0-test",
        chip: Chip::Esp32S3,
        declared: &[],
    };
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

/// Header and payload together just under `MAX_MEDIA_DATAGRAM`: more than a
/// QUIC datagram holds on a path whose MTU is not known to be over 1200.
#[tokio::test(flavor = "current_thread")]
async fn a_packet_too_big_for_the_path_goes_as_a_stream() {
    let size = alpn::MAX_MEDIA_DATAGRAM - HEADER_LEN;
    let (node, addr) = node_with(vec![size], Duration::from_secs(2)).await;
    let client = Client::bind(None, None, false).await.unwrap();
    for round in 0..5 {
        let seen = client
            .subscribe(&addr, &ANY, 1, Duration::from_secs(5), |_, p| {
                assert_eq!(p.len(), size);
            })
            .await
            .unwrap();
        assert_eq!(seen.received, 1, "round {round}");
    }
    let c = &node.state().counters;
    assert_eq!(c.media_send_errors.load(Ordering::Relaxed), 0);
    client.close().await;
    node.shutdown().await;
}

/// A subscriber that takes only small datagrams, or none: the node finds out
/// per connection, and what does not fit goes as a stream. The limit is the
/// subscriber's own here, so the test does not wait on MTU discovery.
#[tokio::test(flavor = "current_thread")]
async fn a_datagram_limit_of_the_subscriber_is_kept() {
    let sizes = [900 - HEADER_LEN, 300, alpn::MAX_MEDIA_DATAGRAM - HEADER_LEN];
    let (node, addr) = node_with(sizes.to_vec(), Duration::ZERO).await;
    for (limit, as_datagrams) in [(Some(600), 1), (None, 0)] {
        let transport = QuicTransportConfig::builder()
            .datagram_receive_buffer_size(limit)
            .build();
        let endpoint = Endpoint::builder(presets::Empty)
            .crypto_provider(Arc::new(rusty_esp_iroh_host::crypto::provider()))
            .relay_mode(iroh::RelayMode::Disabled)
            .transport_config(transport)
            .bind()
            .await
            .unwrap();
        let conn = endpoint.connect(addr.clone(), alpn::MEDIA).await.unwrap();
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        let ask = rpc::encode_frame(&ANY).unwrap();
        send.write_all(&ask).await.unwrap();
        send.finish().unwrap();
        let mut got = Vec::new();
        for _ in 0..sizes.len() - as_datagrams {
            let uni = tokio::time::timeout(Duration::from_secs(5), conn.accept_uni());
            let mut uni = uni
                .await
                .expect("a stream for each packet too big")
                .unwrap();
            let bytes = uni.read_to_end(alpn::MAX_MEDIA_PACKET).await.unwrap();
            got.push(bytes.len() - HEADER_LEN);
        }
        for _ in 0..as_datagrams {
            let bytes = conn.read_datagram().await.unwrap();
            got.push(bytes.len() - HEADER_LEN);
        }
        got.sort_unstable();
        let mut want = sizes;
        want.sort_unstable();
        assert_eq!(got, want, "limit {limit:?}");
        endpoint.close().await;
    }
    let c = &node.state().counters;
    assert_eq!(c.media_send_errors.load(Ordering::Relaxed), 0);
    node.shutdown().await;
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

/// Accepts a subscription, starts one packet and never finishes it.
#[derive(Debug)]
struct Stalls;

impl ProtocolHandler for Stalls {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = connection.accept_bi().await?;
        let ask = recv
            .read_to_end(1024)
            .await
            .map_err(AcceptError::from_err)?;
        send.write_all(&ask).await.map_err(AcceptError::from_err)?;
        send.finish()?;
        let mut uni = connection.open_uni().await?;
        uni.write_all(b"JM\x01")
            .await
            .map_err(AcceptError::from_err)?;
        connection.closed().await;
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_packet_does_not_outlast_the_subscription() {
    let endpoint = Endpoint::builder(presets::Empty)
        .crypto_provider(Arc::new(rusty_esp_iroh_host::crypto::provider()))
        .relay_mode(iroh::RelayMode::Disabled)
        .bind()
        .await
        .unwrap();
    let port = endpoint.bound_sockets()[0].port();
    let addr = EndpointAddr::new(endpoint.id()).with_ip_addr((Ipv4Addr::LOCALHOST, port).into());
    let router = Router::builder(endpoint)
        .accept(alpn::MEDIA, Stalls)
        .spawn();
    let client = Client::bind(None, None, false).await.unwrap();
    let seen = tokio::time::timeout(
        Duration::from_secs(10),
        client.subscribe(&addr, &ANY, 1, Duration::from_millis(500), |_, _| {}),
    )
    .await
    .expect("the subscription ends when its time is up")
    .unwrap();
    assert_eq!(seen.received, 0);
    client.close().await;
    router.shutdown().await.unwrap();
}

/// Says nothing, ever, and counts itself while it lives.
struct Silent(Arc<AtomicU32>);

impl MediaSource for Silent {
    fn next_packet(&mut self) -> Option<(PacketHeader, Vec<u8>)> {
        unreachable!("the node polls")
    }
    fn poll_packet(&mut self, wait: Duration) -> Polled {
        std::thread::sleep(wait.min(Duration::from_millis(50)));
        Polled::Idle
    }
    fn interval(&self) -> Duration {
        Duration::ZERO
    }
}

impl Drop for Silent {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A subscriber leaves while its source has nothing to say: the source, and
/// the thread it waits on, go with it.
#[tokio::test(flavor = "current_thread")]
async fn a_silent_source_does_not_outlive_its_subscriber() {
    let live = Arc::new(AtomicU32::new(0));
    let made = live.clone();
    let (node, addr) = node_from(Arc::new(move |_: &Subscribe| -> Box<dyn MediaSource> {
        made.fetch_add(1, Ordering::Relaxed);
        Box::new(Silent(made.clone()))
    }))
    .await;
    let client = Client::bind(None, None, false).await.unwrap();
    let seen = client
        .subscribe(&addr, &ANY, 1, Duration::from_millis(500), |_, _| {})
        .await
        .unwrap();
    assert_eq!(seen.received, 0);
    client.close().await;
    let gone = async {
        while live.load(Ordering::Relaxed) > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), gone)
        .await
        .expect("the source is dropped");
    node.shutdown().await;
}
