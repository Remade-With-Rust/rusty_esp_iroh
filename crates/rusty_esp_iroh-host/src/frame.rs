//! A media packet as the bytes QUIC sends, without a stop in between.

use bytes::Bytes;
use rusty_esp_iroh_core::esp_core::error::Result;
use rusty_esp_iroh_core::media::{HEADER_LEN, PacketHeader};

/// Header and payload as one datagram, assembled in the buffer it is sent
/// from.
pub(crate) fn datagram(header: &PacketHeader, payload: &[u8]) -> Result<Bytes> {
    let mut head = [0u8; HEADER_LEN];
    header.encode(&mut head)?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&head);
    out.extend_from_slice(payload);
    Ok(Bytes::from(out))
}

/// Header and payload as the two chunks of one uni-stream. The frame itself
/// is handed over, not copied: QUIC keeps it until it is acknowledged, where
/// a write from a slice would have made it a copy to keep.
pub(crate) fn stream(header: &PacketHeader, payload: Vec<u8>) -> Result<[Bytes; 2]> {
    let mut head = [0u8; HEADER_LEN];
    header.encode(&mut head)?;
    Ok([Bytes::copy_from_slice(&head), Bytes::from(payload)])
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assert_eq!(datagram(&header, &payload).unwrap(), want);
            // a payload with room to spare, as a source that grew it leaves
            let mut roomy = Vec::with_capacity(n * 2 + 3);
            roomy.extend_from_slice(&payload);
            assert_eq!(stream(&header, roomy).unwrap().concat(), want);
        }
    }
}
