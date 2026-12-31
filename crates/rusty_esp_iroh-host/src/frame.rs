//! A media packet as the bytes QUIC sends, without a stop in between.
//!
//! The caller writes the header, once, before it is known which way the packet
//! goes: a writer called from both ways stays out of line in a small build.

use bytes::Bytes;
use rusty_esp_iroh_core::media::HEADER_LEN;

/// Header and payload as one datagram, assembled in the buffer it is sent
/// from.
#[inline]
pub(crate) fn datagram(head: &[u8; HEADER_LEN], payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(head);
    out.extend_from_slice(payload);
    Bytes::from(out)
}

/// Header and payload as the two chunks of one uni-stream. The frame itself
/// is handed over, not copied: QUIC keeps it until it is acknowledged, where
/// a write from a slice would have made it a copy to keep.
#[inline]
pub(crate) fn stream(head: &[u8; HEADER_LEN], payload: Vec<u8>) -> [Bytes; 2] {
    [Bytes::copy_from_slice(head), Bytes::from(payload)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusty_esp_iroh_core::media::PacketHeader;

    /// What the node sent before: a zeroed header, the payload behind it.
    fn one_buffer(header: &PacketHeader, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; HEADER_LEN];
        header.encode(&mut buf[..HEADER_LEN]).unwrap();
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn both_shapes_carry_the_bytes_one_buffer_did() {
        for n in [0usize, 1, 23, 24, 900, 1175, 1176, 1177, 40_003] {
            let payload: Vec<u8> = (0..n).map(|i| (i * 31 + 7) as u8).collect();
            let header = PacketHeader {
                seq: 0xDEAD_0000 | n as u32,
                timestamp_us: u64::MAX - n as u64,
                codec: *b"mjpg",
                flags: 5,
                len: n as u32,
            };
            let want = one_buffer(&header, &payload);
            let mut head = [0xEE; HEADER_LEN];
            header.encode(&mut head).unwrap();
            assert_eq!(datagram(&head, &payload), want);
            // a payload with room to spare, as a source that grew it leaves
            let mut roomy = Vec::with_capacity(n * 2 + 3);
            roomy.extend_from_slice(&payload);
            assert_eq!(stream(&head, roomy).concat(), want);
        }
    }
}
