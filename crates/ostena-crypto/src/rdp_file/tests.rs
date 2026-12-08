use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use ostena_common::secret::SecretBytes;
use proptest::prelude::*;

use super::*;
use crate::pki::testing::{TestPki, valid};

fn ecdsa_publisher() -> Publisher {
    let pki = TestPki::new("rdp").unwrap();
    let (chain, key) = pki.rdp_publisher().unwrap();
    Publisher::from_pem(chain.as_bytes(), &key, Algorithm::EcdsaP256).unwrap()
}

/// What a verifier reads back from a `signature` value.
struct Read {
    certificates: usize,
    signer: Vec<u8>,
    attributes: Vec<u8>,
    digest: Vec<u8>,
    algorithm: Vec<u8>,
    signature: Vec<u8>,
}

/// An independent reading of the value: header, then the CMS structure.
fn read(value: &str) -> Read {
    let blob = base64::engine::general_purpose::STANDARD
        .decode(value)
        .unwrap();
    assert_eq!(&blob[..4], &0x0001_0001u32.to_le_bytes());
    assert_eq!(&blob[4..8], &1u32.to_le_bytes());
    let len = u32::from_le_bytes(blob[8..12].try_into().unwrap()) as usize;
    assert_eq!(len, blob.len() - 12);
    let mut outer = Reader::new(&blob[12..]);
    let mut info = outer.nested(tag::SEQUENCE, "ci").unwrap();
    outer.finish("ci").unwrap();
    assert_eq!(info.expect(tag::OID, "oid").unwrap(), oid::SIGNED_DATA);
    let mut explicit = info.nested(tag::context(0), "content").unwrap();
    let mut sd = explicit.nested(tag::SEQUENCE, "sd").unwrap();
    assert_eq!(sd.small("version").unwrap(), 1);
    sd.expect(tag::SET, "digests").unwrap();
    let mut encap = sd.nested(tag::SEQUENCE, "encap").unwrap();
    assert_eq!(encap.expect(tag::OID, "data").unwrap(), oid::DATA);
    // Detached: no eContent.
    encap.finish("encap").unwrap();
    let mut certs = sd.nested(tag::context(0), "certs").unwrap();
    let mut certificates = 0;
    while !certs.is_empty() {
        certs.expect(tag::SEQUENCE, "cert").unwrap();
        certificates += 1;
    }
    let mut infos = sd.nested(tag::SET, "signer infos").unwrap();
    sd.finish("sd").unwrap();
    let mut si = infos.nested(tag::SEQUENCE, "si").unwrap();
    infos.finish("one signer").unwrap();
    assert_eq!(si.small("version").unwrap(), 1);
    let (_, signer) = si.expect_whole(tag::SEQUENCE, "sid").unwrap();
    si.expect(tag::SEQUENCE, "digest").unwrap();
    let attributes = si.expect(tag::context(0), "attrs").unwrap();
    let mut algorithm = si.nested(tag::SEQUENCE, "alg").unwrap();
    let algorithm = algorithm.expect(tag::OID, "alg oid").unwrap().to_vec();
    let signature = si.expect(tag::OCTET_STRING, "sig").unwrap().to_vec();
    si.finish("si").unwrap();
    let mut digest = None;
    let mut attrs = Reader::new(attributes);
    while !attrs.is_empty() {
        let mut attr = attrs.nested(tag::SEQUENCE, "attr").unwrap();
        let id = attr.expect(tag::OID, "attr oid").unwrap();
        let mut values = attr.nested(tag::SET, "values").unwrap();
        if id == oid::MESSAGE_DIGEST {
            digest = Some(values.expect(tag::OCTET_STRING, "md").unwrap().to_vec());
        }
    }
    Read {
        certificates,
        signer: signer.to_vec(),
        attributes: write::element(tag::SET, attributes),
        digest: digest.unwrap(),
        algorithm,
        signature,
    }
}

#[test]
fn an_ecdsa_signature_verifies_with_the_publisher_certificate() {
    let publisher = ecdsa_publisher();
    assert_eq!(publisher.algorithm(), Algorithm::EcdsaP256);
    assert!(publisher.p256_public_key().is_some());
    let content = "full address:s:gw.example\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes);
    let content: Vec<u8> = content.collect();
    let r = read(&publisher.sign(&content).unwrap());
    assert_eq!(r.certificates, 2);
    assert_eq!(r.algorithm, oid::ECDSA_SHA256);
    assert_eq!(r.digest, crate::sha256::digest(&content));
    let parsed = parse_certificate(publisher.certificate()).unwrap();
    assert_eq!(r.signer, parsed.signer);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &parsed.public_key)
        .verify(&r.attributes, &r.signature)
        .unwrap();
}

#[test]
fn an_rsa_signature_verifies_with_the_publisher_certificate() {
    let pki = TestPki::new("rdp-rsa").unwrap();
    let pair = RsaKeyPair::generate(KeySize::Rsa3072).unwrap();
    let pkcs8 = pair.as_der().unwrap();
    let cert = pki
        .root
        .sign_rdp_publisher_rsa(pair.public_key().as_ref(), valid())
        .unwrap();
    let chain = crate::pki::pem_certificate(&cert);
    let key = crate::pki::pem_private_key(&SecretBytes::from(pkcs8.as_ref().to_vec()));
    // The key of one algorithm is refused for the other.
    assert!(matches!(
        Publisher::from_pem(chain.as_bytes(), &key, Algorithm::EcdsaP256),
        Err(RdpFileError::Key(_))
    ));
    let publisher = Publisher::from_pem(chain.as_bytes(), &key, Algorithm::Rsa).unwrap();
    assert_eq!(publisher.algorithm().as_str(), "rsa-pkcs1-sha256");
    let r = read(&publisher.sign(b"content").unwrap());
    assert_eq!(r.algorithm, oid::RSA_SHA256);
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pair.public_key().as_ref())
        .verify(&r.attributes, &r.signature)
        .unwrap();
}

#[test]
fn a_short_rsa_key_is_refused() {
    let pki = TestPki::new("rdp-rsa2048").unwrap();
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let pkcs8 = pair.as_der().unwrap();
    let cert = pki
        .root
        .sign_rdp_publisher_rsa(pair.public_key().as_ref(), valid())
        .unwrap();
    let chain = crate::pki::pem_certificate(&cert);
    let key = crate::pki::pem_private_key(&SecretBytes::from(pkcs8.as_ref().to_vec()));
    assert!(matches!(
        Publisher::from_pem(chain.as_bytes(), &key, Algorithm::Rsa),
        Err(RdpFileError::Key(_))
    ));
}

#[test]
fn a_key_of_another_certificate_is_refused() {
    let pki = TestPki::new("rdp").unwrap();
    let (chain, _) = pki.rdp_publisher().unwrap();
    let (_, other) = pki.rdp_publisher().unwrap();
    assert!(matches!(
        Publisher::from_pem(chain.as_bytes(), &other, Algorithm::EcdsaP256),
        Err(RdpFileError::Key(_))
    ));
    let (_, key) = pki.rdp_publisher().unwrap();
    assert!(matches!(
        Publisher::from_pem(b"", &key, Algorithm::EcdsaP256),
        Err(RdpFileError::Certificate(_))
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Any content is signed, and the digest is that of the content.
    #[test]
    fn prop_any_content_is_signed(content in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let publisher = ecdsa_publisher();
        let r = read(&publisher.sign(&content).unwrap());
        prop_assert_eq!(r.digest, crate::sha256::digest(&content).to_vec());
    }
}
