//! A QUIC-capable rustls `CryptoProvider` over rustls-rustcrypto — pure Rust,
//! AES-128-GCM + X25519 only.
//!
//! Vendored from n0's `iroh-esp32-examples` (`quic_crypto_provider.rs`,
//! MIT OR Apache-2.0, © n0 computer) with formatting changes only. It is the
//! configuration that makes iroh build for Xtensa, and it is what keeps `ring`
//! and `aws-lc` out of every Janus graph, host included. rustls-rustcrypto
//! provides the TLS 1.3 suites but leaves `quic: None`; this adds the QUIC
//! header protection (RFC 9001 §5.4) and packet encryption for AES-128-GCM.
//!
//! `aes` 0.8 / `aes-gcm` 0.10 still speak `generic-array` 0.14, which newer
//! releases mark deprecated; those are the versions rustls-rustcrypto's
//! branch pins, so the deprecation is allowed here until the branch moves.
#![allow(deprecated)]

use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes_gcm::aead::AeadInPlace as _;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    OutboundOpaqueMessage, OutboundPlainMessage, Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::{CipherSuiteCommon, CryptoProvider};
use rustls::{CipherSuite, ConnectionTrafficSecrets, SupportedCipherSuite, Tls13CipherSuite, quic};

/// Build the provider: rustls-rustcrypto with QUIC support, AES-128-GCM and
/// X25519 only (ChaCha20 and the NIST curves are dropped for binary size;
/// iroh authenticates peers with ed25519 at the QUIC layer, not with TLS
/// certificates).
#[must_use]
pub fn provider() -> CryptoProvider {
    let base = rustls_rustcrypto::provider();
    let cipher_suites: Vec<SupportedCipherSuite> = base
        .cipher_suites
        .iter()
        .filter_map(|suite| match suite {
            SupportedCipherSuite::Tls13(tls13)
                if tls13.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256 =>
            {
                Some(SupportedCipherSuite::Tls13(QUIC_AES_128_GCM))
            }
            _ => None,
        })
        .collect();
    let kx_groups = base
        .kx_groups
        .into_iter()
        .filter(|g| g.name() == rustls::NamedGroup::X25519)
        .collect();
    CryptoProvider {
        cipher_suites,
        kx_groups,
        ..base
    }
}

static QUIC_AES_128_GCM: &Tls13CipherSuite = {
    #[allow(unreachable_patterns)]
    match &rustls_rustcrypto::TLS13_AES_128_GCM_SHA256 {
        SupportedCipherSuite::Tls13(inner) => &Tls13CipherSuite {
            common: CipherSuiteCommon {
                suite: inner.common.suite,
                hash_provider: inner.common.hash_provider,
                confidentiality_limit: inner.common.confidentiality_limit,
            },
            hkdf_provider: inner.hkdf_provider,
            aead_alg: &Records(inner.aead_alg),
            quic: Some(&Aes128GcmQuic),
        },
        _ => unreachable!(),
    }
};

/// The suite's TLS record protection, each key set up by its first record.
///
/// rustls makes a record cipher for every traffic secret of a handshake, four
/// on each side, for a QUIC connection too. QUIC has no records: it takes the
/// secrets and protects packets with [`Aes128GcmQuic`], so there an AES key
/// schedule and a GHASH key were worked out four times to be dropped unused.
/// The TLS connection to a relay does send records and gets the same ciphers.
struct Records(&'static dyn Tls13AeadAlgorithm);

impl Tls13AeadAlgorithm for Records {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(RecordCipher {
            algorithm: self.0,
            key,
            iv,
            cipher: None,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(RecordCipher {
            algorithm: self.0,
            key,
            iv,
            cipher: None,
        })
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        self.0.extract_keys(key, iv)
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }
}

/// One direction of [`Records`]: the key, then the cipher made from it.
struct RecordCipher<C: ?Sized> {
    algorithm: &'static dyn Tls13AeadAlgorithm,
    key: AeadKey,
    iv: Iv,
    cipher: Option<Box<C>>,
}

impl<C: ?Sized> RecordCipher<C> {
    fn cipher(
        &mut self,
        make: fn(&'static dyn Tls13AeadAlgorithm, AeadKey, Iv) -> Box<C>,
    ) -> &mut C {
        self.cipher.get_or_insert_with(|| {
            // Replaced, not moved out of: no copy of the key stays behind.
            let key = core::mem::replace(&mut self.key, AeadKey::from([0; 32]));
            make(self.algorithm, key, core::mem::take(&mut self.iv))
        })
    }
}

impl MessageEncrypter for RecordCipher<dyn MessageEncrypter> {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        self.cipher(|a, key, iv| a.encrypter(key, iv))
            .encrypt(msg, seq)
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        match &self.cipher {
            Some(cipher) => cipher.encrypted_payload_len(payload_len),
            // RFC 8446 section 5.2: the content type, then AES-GCM's tag
            None => payload_len + 1 + 16,
        }
    }
}

impl MessageDecrypter for RecordCipher<dyn MessageDecrypter> {
    fn decrypt<'a>(
        &mut self,
        msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, rustls::Error> {
        self.cipher(|a, key, iv| a.decrypter(key, iv))
            .decrypt(msg, seq)
    }
}

struct Aes128GcmQuic;

impl quic::Algorithm for Aes128GcmQuic {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        Box::new(Aes128GcmPacketKey::new(key, iv))
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        Box::new(AesHeaderProtectionKey::new(&key))
    }

    fn aead_key_len(&self) -> usize {
        16
    }
}

/// QUIC header protection with AES-ECB (RFC 9001 §5.4.3).
///
/// Holds the expanded key: every packet sent and every packet received is
/// masked with one block under it, and expanding it costs several times that
/// block. `aes` is built with `zeroize`, so the schedule is wiped on drop as
/// the `AeadKey` it came from is.
struct AesHeaderProtectionKey(aes::Aes128);

impl quic::HeaderProtectionKey for AesHeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        let mask = self.mask(sample);
        apply_header_mask(&mask, first, packet_number, false);
        Ok(())
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        let mask = self.mask(sample);
        apply_header_mask(&mask, first, packet_number, true);
        Ok(())
    }

    #[inline]
    fn sample_len(&self) -> usize {
        16
    }
}

impl AesHeaderProtectionKey {
    fn new(key: &AeadKey) -> Self {
        use aes::cipher::generic_array::GenericArray;
        Self(aes::Aes128::new(GenericArray::from_slice(key.as_ref())))
    }

    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        use aes::cipher::generic_array::GenericArray;
        let mut block = GenericArray::clone_from_slice(sample);
        self.0.encrypt_block(&mut block);
        let mut mask = [0u8; 5];
        mask.copy_from_slice(&block[..5]);
        mask
    }
}

/// QUIC packet protection with AES-128-GCM.
struct Aes128GcmPacketKey {
    iv: Iv,
    key: aes_gcm::Aes128Gcm,
}

impl Aes128GcmPacketKey {
    fn new(key: AeadKey, iv: Iv) -> Self {
        use aes_gcm::KeyInit;
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key.as_ref()).expect("16-byte key");
        Self { iv, key: cipher }
    }

    fn seal(
        &self,
        nonce_bytes: [u8; 12],
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, rustls::Error> {
        let nonce = aes_gcm::Nonce::from_slice(&nonce_bytes);
        let tag = self
            .key
            .encrypt_in_place_detached(nonce, aad, payload)
            .map_err(|_| rustls::Error::EncryptError)?;
        Ok(quic::Tag::from(tag.as_ref()))
    }

    fn open<'a>(
        &self,
        nonce_bytes: [u8; 12],
        aad: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        let nonce = aes_gcm::Nonce::from_slice(&nonce_bytes);
        let payload_len = payload
            .len()
            .checked_sub(16)
            .ok_or(rustls::Error::DecryptError)?;
        let (msg, tag_bytes) = payload.split_at_mut(payload_len);
        let tag = aes_gcm::Tag::from_slice(tag_bytes);
        self.key
            .decrypt_in_place_detached(nonce, aad, msg, tag)
            .map_err(|_| rustls::Error::DecryptError)?;
        Ok(&payload[..payload_len])
    }
}

impl quic::PacketKey for Aes128GcmPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, rustls::Error> {
        self.seal(
            rustls::crypto::cipher::Nonce::new(&self.iv, packet_number).0,
            aad,
            payload,
        )
    }

    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, rustls::Error> {
        self.seal(
            rustls::crypto::cipher::Nonce::for_path(path_id, &self.iv, packet_number).0,
            aad,
            payload,
        )
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        aad: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        self.open(
            rustls::crypto::cipher::Nonce::new(&self.iv, packet_number).0,
            aad,
            payload,
        )
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        aad: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        self.open(
            rustls::crypto::cipher::Nonce::for_path(path_id, &self.iv, packet_number).0,
            aad,
            payload,
        )
    }

    #[inline]
    fn tag_len(&self) -> usize {
        16
    }

    fn integrity_limit(&self) -> u64 {
        1 << 52
    }

    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }
}

/// RFC 9001 §5.4.1: mask the first byte's low bits and the packet-number bytes.
fn apply_header_mask(mask: &[u8; 5], first: &mut u8, packet_number: &mut [u8], masked: bool) {
    let bits = if *first & 0x80 == 0x80 { 0x0f } else { 0x1f };
    let first_plain = if masked {
        *first ^ (mask[0] & bits)
    } else {
        *first
    };
    let pn_len = (first_plain & 0x03) as usize + 1;
    *first ^= mask[0] & bits;
    for (b, m) in packet_number.iter_mut().zip(&mask[1..]).take(pn_len) {
        *b ^= m;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_offers_exactly_aes128gcm_and_x25519() {
        let p = provider();
        assert_eq!(p.cipher_suites.len(), 1);
        assert_eq!(
            p.cipher_suites[0].suite(),
            CipherSuite::TLS13_AES_128_GCM_SHA256
        );
        assert_eq!(p.kx_groups.len(), 1);
        assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::X25519);
    }

    /// RFC 9001 Appendix A.2 and A.3: the client's and the server's Initial
    /// samples and the masks they give, one key used for many packets.
    #[test]
    fn header_masks_are_the_rfcs() {
        let keys = quic::Keys::initial(
            quic::Version::V1,
            QUIC_AES_128_GCM,
            &Aes128GcmQuic,
            &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
            rustls::Side::Client,
        );
        let sample_c = [
            0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23,
            0xdc, 0x9b,
        ];
        let sample_s = [
            0x2c, 0xd0, 0x99, 0x1c, 0xd2, 0x5b, 0x0a, 0xac, 0x40, 0x6a, 0x58, 0x16, 0xb6, 0x39,
            0x41, 0x00,
        ];
        for _ in 0..3 {
            // A.2: mask 437b9aec36 turns c3 | 00000002 into c0 | 7b9aec34
            let (mut first, mut pn) = (0xc3u8, [0u8, 0, 0, 2]);
            keys.local
                .header
                .encrypt_in_place(&sample_c, &mut first, &mut pn)
                .unwrap();
            assert_eq!((first, pn), (0xc0, [0x7b, 0x9a, 0xec, 0x34]));
            // A.3: mask 2ec0d8356a turns c1 | 0001 into cf | c0d9
            let (mut first, mut pn) = (0xcfu8, [0xc0u8, 0xd9]);
            keys.remote
                .header
                .decrypt_in_place(&sample_s, &mut first, &mut pn)
                .unwrap();
            assert_eq!((first, pn), (0xc1, [0, 1]));
        }
    }

    /// Hands out the 16-byte keys rustls derives, which nothing else can make.
    struct Capture(std::sync::Mutex<Vec<(AeadKey, Iv)>>);

    impl quic::Algorithm for Capture {
        fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
            self.0.lock().unwrap().push((key, iv));
            use aes_gcm::KeyInit;
            Box::new(Aes128GcmPacketKey {
                iv: Iv::default(),
                key: aes_gcm::Aes128Gcm::new(&[0; 16].into()),
            })
        }
        fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
            Aes128GcmQuic.header_protection_key(key)
        }
        fn aead_key_len(&self) -> usize {
            16
        }
    }

    fn plain_suite() -> &'static Tls13CipherSuite {
        match &rustls_rustcrypto::TLS13_AES_128_GCM_SHA256 {
            SupportedCipherSuite::Tls13(s) => s,
            #[allow(unreachable_patterns)]
            _ => unreachable!(),
        }
    }

    /// Two copies of the client's and the server's Initial key and IV.
    fn key_pairs(cid: &[u8]) -> Vec<[(AeadKey, Iv); 2]> {
        static CAPTURE: Capture = Capture(std::sync::Mutex::new(Vec::new()));
        static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _one = ONE_AT_A_TIME.lock().unwrap();
        for _ in 0..2 {
            let v = quic::Version::V1;
            quic::Keys::initial(v, plain_suite(), &CAPTURE, cid, rustls::Side::Client);
        }
        let mut all = std::mem::take(&mut *CAPTURE.0.lock().unwrap());
        let second = all.split_off(2);
        all.into_iter().zip(second).map(|(a, b)| [a, b]).collect()
    }

    #[test]
    fn header_mask_round_trips() {
        let mask = [0xA5, 0x01, 0x02, 0x03, 0x04];
        let mut first = 0x43u8; // short header, pn_len = 4
        let mut pn = [10u8, 20, 30, 40];
        apply_header_mask(&mask, &mut first, &mut pn, false);
        assert_ne!(first, 0x43);
        apply_header_mask(&mask, &mut first, &mut pn, true);
        assert_eq!(first, 0x43);
        assert_eq!(pn, [10, 20, 30, 40]);
    }

    /// One record, its payload in two chunks when it can be.
    fn sealed(c: &mut dyn MessageEncrypter, seq: u64, payload: &[u8]) -> Vec<u8> {
        let (a, b) = payload.split_at(payload.len() / 2);
        let chunks = [a, b];
        let msg = OutboundPlainMessage {
            typ: rustls::ContentType::ApplicationData,
            version: rustls::ProtocolVersion::TLSv1_3,
            payload: rustls::crypto::cipher::OutboundChunks::new(&chunks),
        };
        c.encrypt(msg, seq).unwrap().encode()
    }

    fn opened(
        c: &mut dyn MessageDecrypter,
        seq: u64,
        record: &[u8],
    ) -> core::result::Result<Vec<u8>, String> {
        let mut body = record[5..].to_vec();
        let msg = InboundOpaqueMessage::new(
            rustls::ContentType::ApplicationData,
            rustls::ProtocolVersion::TLSv1_2,
            &mut body,
        );
        c.decrypt(msg, seq)
            .map(|m| m.payload.to_vec())
            .map_err(|e| format!("{e:?}"))
    }

    #[test]
    fn records_are_the_suites_own() {
        let plain = plain_suite().aead_alg;
        let later = Records(plain);
        assert_eq!(later.key_len(), plain.key_len());
        assert_eq!(later.fips(), plain.fips());
        for cid in [&b"a"[..], b"janus-cid", &[0xFF; 20]] {
            let mut pairs = key_pairs(cid).into_iter();
            let ([a, b], [c, d]) = (pairs.next().unwrap(), pairs.next().unwrap());
            // sealing: the same length told before and after, the same bytes
            let (mut want, mut got) = (plain.encrypter(a.0, a.1), later.encrypter(b.0, b.1));
            for (i, n) in [0usize, 1, 15, 16, 17, 300, 16_384].into_iter().enumerate() {
                assert_eq!(got.encrypted_payload_len(n), want.encrypted_payload_len(n));
                let payload: Vec<u8> = (0..n).map(|j| (i * 7 + j * 13) as u8).collect();
                let seq = [0, 1, u64::from(u32::MAX), u64::MAX][i % 4];
                assert_eq!(
                    sealed(&mut *got, seq, &payload),
                    sealed(&mut *want, seq, &payload)
                );
                assert_eq!(got.encrypted_payload_len(n), want.encrypted_payload_len(n));
            }
            // opening: a first record that is damaged, then good, short, replayed
            let mut from = plain.encrypter(c.0, c.1);
            let mut pairs = key_pairs(cid).into_iter().skip(1);
            let [c, d2] = pairs.next().unwrap();
            drop(d);
            let (mut want, mut got) = (plain.decrypter(c.0, c.1), later.decrypter(d2.0, d2.1));
            let good = sealed(&mut *from, 4, b"a record of some length");
            let mut bad = good.clone();
            *bad.last_mut().unwrap() ^= 1;
            for (seq, record) in [
                (4, &bad[..]),
                (4, &good[..]),
                (5, &good[..]),
                (4, &good[..12]),
                (4, &good[..5]),
                (4, &good[..]),
            ] {
                assert_eq!(
                    opened(&mut *got, seq, record),
                    opened(&mut *want, seq, record)
                );
            }
        }
    }

    /// [`Records`] over the suite's cipher, counting the ones it makes.
    struct Counted(core::sync::atomic::AtomicU32);

    impl Tls13AeadAlgorithm for Counted {
        fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
            self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            plain_suite().aead_alg.encrypter(key, iv)
        }
        fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
            self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            plain_suite().aead_alg.decrypter(key, iv)
        }
        fn key_len(&self) -> usize {
            16
        }
        fn extract_keys(
            &self,
            key: AeadKey,
            iv: Iv,
        ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
            plain_suite().aead_alg.extract_keys(key, iv)
        }
    }

    /// The provider's suite but for its record ciphers.
    const fn with_records(aead_alg: &'static Records) -> Tls13CipherSuite {
        Tls13CipherSuite {
            common: CipherSuiteCommon {
                suite: QUIC_AES_128_GCM.common.suite,
                hash_provider: QUIC_AES_128_GCM.common.hash_provider,
                confidentiality_limit: QUIC_AES_128_GCM.common.confidentiality_limit,
            },
            hkdf_provider: QUIC_AES_128_GCM.hkdf_provider,
            aead_alg,
            quic: QUIC_AES_128_GCM.quic,
        }
    }

    /// Takes any raw key, and checks that the peer holds it.
    #[derive(Debug)]
    struct AnyKey(rustls::crypto::WebPkiSupportedAlgorithms);

    impl rustls::client::danger::ServerCertVerifier for AnyKey {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            unreachable!("TLS 1.3 only")
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            let spki = rustls::pki_types::SubjectPublicKeyInfoDer::from(cert.as_ref());
            rustls::crypto::verify_tls13_signature_with_raw_key(message, &spki, dss, &self.0)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.supported_schemes()
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    /// Both ends' configuration, over a provider that is ours but for `suite`.
    fn configs(
        suite: &'static Tls13CipherSuite,
    ) -> (
        std::sync::Arc<rustls::ClientConfig>,
        std::sync::Arc<rustls::ServerConfig>,
    ) {
        use rustls::pki_types;
        use std::sync::Arc;
        let provider = Arc::new(CryptoProvider {
            cipher_suites: vec![SupportedCipherSuite::Tls13(suite)],
            ..provider()
        });
        let seed = [0x5A; 32];
        let public = iroh::SecretKey::from_bytes(&seed).public();
        let spki = rustls::sign::public_key_to_spki(&pki_types::alg_id::ED25519, public.as_bytes());
        let mut pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8.extend_from_slice(&seed);
        let key = provider
            .key_provider
            .load_private_key(pki_types::PrivatePkcs8KeyDer::from(pkcs8).into())
            .unwrap();
        let cert = pki_types::CertificateDer::from(spki.as_ref().to_vec());
        let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![cert], key));
        let client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyKey(
                provider.signature_verification_algorithms,
            )))
            .with_no_client_auth();
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(
                rustls::server::AlwaysResolvesServerRawPublicKeys::new(certified),
            ));
        (Arc::new(client), Arc::new(server))
    }

    #[test]
    fn a_quic_handshake_makes_no_record_cipher() {
        static MADE: Counted = Counted(core::sync::atomic::AtomicU32::new(0));
        static SUITE: Tls13CipherSuite = with_records(&Records(&MADE));
        let (client, server) = configs(&SUITE);
        let v = quic::Version::V1;
        let name = "janus.test".try_into().unwrap();
        let mut c = quic::ClientConnection::new(client, v, name, vec![1]).unwrap();
        let mut s = quic::ServerConnection::new(server, v, vec![2]).unwrap();
        let mut keys = [Vec::new(), Vec::new()];
        // What is written before a change of keys goes over by itself, as a
        // transport sends it: rustls refuses a message that spans two keys.
        for _ in 0..8 {
            loop {
                let mut buf = Vec::new();
                let change = c.write_hs(&mut buf);
                s.read_hs(&buf).unwrap();
                let Some(change) = change else { break };
                keys[0].push(change);
            }
            loop {
                let mut buf = Vec::new();
                let change = s.write_hs(&mut buf);
                c.read_hs(&buf).unwrap();
                let Some(change) = change else { break };
                keys[1].push(change);
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking());
        assert_eq!((keys[0].len(), keys[1].len()), (2, 2));
        assert_eq!(MADE.0.load(core::sync::atomic::Ordering::Relaxed), 0);
        // and the packet keys it did make agree
        let (quic::KeyChange::OneRtt { keys: a, .. }, quic::KeyChange::OneRtt { keys: b, .. }) =
            (keys[0].pop().unwrap(), keys[1].pop().unwrap())
        else {
            panic!("the second change is to 1-RTT")
        };
        let mut packet = b"a packet".to_vec();
        let tag = a
            .local
            .packet
            .encrypt_in_place(9, b"h", &mut packet)
            .unwrap();
        packet.extend_from_slice(tag.as_ref());
        let plain = b.remote.packet.decrypt_in_place(9, b"h", &mut packet);
        assert_eq!(plain.unwrap(), b"a packet");
    }

    #[test]
    fn a_tls_connection_still_seals_its_records() {
        use std::io::{Read, Write};
        static MADE: Counted = Counted(core::sync::atomic::AtomicU32::new(0));
        static SUITE: Tls13CipherSuite = with_records(&Records(&MADE));
        // the relay's end runs the suite as it is, without `Records`
        let (client, _) = configs(&SUITE);
        let (_, server) = configs(plain_suite());
        let mut c =
            rustls::ClientConnection::new(client, "janus.test".try_into().unwrap()).unwrap();
        let mut s = rustls::ServerConnection::new(server).unwrap();
        c.writer().write_all(&[7; 20_000]).unwrap();
        let mut got = Vec::new();
        for round in 0..8 {
            let mut wire = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut wire).unwrap();
            }
            let mut at = &wire[..];
            while !at.is_empty() {
                s.read_tls(&mut at).unwrap();
                s.process_new_packets().unwrap();
                let _ = s.reader().read_to_end(&mut got);
            }
            if round == 4 {
                s.writer().write_all(b"back").unwrap();
            }
            wire.clear();
            while s.wants_write() {
                s.write_tls(&mut wire).unwrap();
            }
            let mut at = &wire[..];
            while !at.is_empty() {
                c.read_tls(&mut at).unwrap();
                c.process_new_packets().unwrap();
            }
        }
        assert_eq!(got, [7; 20_000]);
        let mut back = [0; 4];
        c.reader().read_exact(&mut back).unwrap();
        assert_eq!(&back, b"back");
        assert_eq!(MADE.0.load(core::sync::atomic::Ordering::Relaxed), 4);
    }
}
