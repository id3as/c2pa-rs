use std::str::FromStr;

use der::{Encode, EncodePem, SecretDocument};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use pkcs8::DecodePrivateKey;
use pkcs8::spki;
use spki::ObjectIdentifier;
use fips204::traits::*;

fn mldsa44() {
    let message = [0u8, 1, 2, 3, 4, 5, 6, 7];

    // Generate key pair and signature
    let (pk1, sk) = ml_dsa_44::try_keygen().expect("Generate a key"); // Generate both public and secret keys
    
    let sig = sk.try_sign(&message, &[]).expect("Sign a key"); // Use the secret key to generate a message signature
    
    // Serialize then send the public key, message and signature
    let (pk_send, msg_send, sig_send) = (pk1.into_bytes(), message, sig);
    let sk_bytes = sk.into_bytes();
    eprintln!("ML-DSA-44 key length={}", sk_bytes.len());
    let pki = pkcs8::PrivateKeyInfo::new(spki::AlgorithmIdentifier { oid: ObjectIdentifier::from_str("2.16.840.1.101.3.4.3.17").unwrap() , parameters: None }, sk_bytes.as_slice());
    let mut der = Vec::new();
    pki.encode_to_vec(&mut der).unwrap();
    eprintln!("doc: {}", der.len());

    let pem = pki.to_pem(pkcs8::LineEnding::LF).unwrap();
    eprintln!("{}", pem);

    let (pk_recv, msg_recv, sig_recv) = (pk_send, msg_send, sig_send);

    // Deserialize the public key and signature, then verify the message
    let pk2 = ml_dsa_44::PublicKey::try_from_bytes(pk_recv).expect("key from bytes");
    let v = pk2.verify(&msg_recv, &sig_recv, &[]); // Use the public to verify message signature
    assert!(v);
}

fn mldsa65() {
    let message = [0u8, 1, 2, 3, 4, 5, 6, 7];

    // Generate key pair and signature
    let (pk1, sk) = ml_dsa_65::try_keygen().expect("Generate a key"); // Generate both public and secret keys
    
    let sig = sk.try_sign(&message, &[]).expect("Sign a key"); // Use the secret key to generate a message signature
    
    // Serialize then send the public key, message and signature
    let (pk_send, msg_send, sig_send) = (pk1.into_bytes(), message, sig);
    let sk_bytes = sk.into_bytes();
    eprintln!("ML-DSA-65 key length={}", sk_bytes.len());
    let pki = pkcs8::PrivateKeyInfo::new(spki::AlgorithmIdentifier { oid: ObjectIdentifier::from_str("2.16.840.1.101.3.4.3.18").unwrap() , parameters: None }, sk_bytes.as_slice());
    let mut der = Vec::new();
    pki.encode_to_vec(&mut der).unwrap();
    eprintln!("doc: {}", der.len());

    let pem = pki.to_pem(pkcs8::LineEnding::LF).unwrap();
    eprintln!("{}", pem);

    let (pk_recv, msg_recv, sig_recv) = (pk_send, msg_send, sig_send);

    // Deserialize the public key and signature, then verify the message
    let pk2 = ml_dsa_65::PublicKey::try_from_bytes(pk_recv).expect("key from bytes");
    let v = pk2.verify(&msg_recv, &sig_recv, &[]); // Use the public to verify message signature
    assert!(v);
}


fn mldsa87() {
    let message = [0u8, 1, 2, 3, 4, 5, 6, 7];

    // Generate key pair and signature
    let (pk1, sk) = ml_dsa_87::try_keygen().expect("Generate a key"); // Generate both public and secret keys
    
    let sig = sk.try_sign(&message, &[]).expect("Sign a key"); // Use the secret key to generate a message signature
    
    // Serialize then send the public key, message and signature
    let (pk_send, msg_send, sig_send) = (pk1.into_bytes(), message, sig);
    let sk_bytes = sk.into_bytes();
    eprintln!("ML-DSA-87 key length={}", sk_bytes.len());
    let pki = pkcs8::PrivateKeyInfo::new(spki::AlgorithmIdentifier { oid: ObjectIdentifier::from_str("2.16.840.1.101.3.4.3.19").unwrap() , parameters: None }, sk_bytes.as_slice());
    let mut der = Vec::new();
    pki.encode_to_vec(&mut der).unwrap();
    eprintln!("doc: {}", der.len());

    let pem = pki.to_pem(pkcs8::LineEnding::LF).unwrap();
    eprintln!("{}", pem);

    let (pk_recv, msg_recv, sig_recv) = (pk_send, msg_send, sig_send);

    // Deserialize the public key and signature, then verify the message
    let pk2 = ml_dsa_87::PublicKey::try_from_bytes(pk_recv).expect("key from bytes");
    let v = pk2.verify(&msg_recv, &sig_recv, &[]); // Use the public to verify message signature
    assert!(v);
}
fn main() {
    mldsa44();
    mldsa65();
    mldsa87();
}
