// Copyright 2024 Adobe. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

// Unless required by applicable law or agreed to in writing,
// this software is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR REPRESENTATIONS OF ANY KIND, either express or
// implied. See the LICENSE-MIT and LICENSE-APACHE files for the
// specific language governing permissions and limitations under
// each license.


use std::str::FromStr;

use der::{Decode, SecretDocument};
use fips204::{self, ml_dsa_44, ml_dsa_65, ml_dsa_87, traits::SerDes};
use x509_parser::{error::PEMError, pem::Pem};
use pkcs8::{DecodePrivateKey, ObjectIdentifier, PrivateKeyInfo};
use fips204::traits::{Signer, Verifier};


use crate::crypto::{
    raw_signature::{RawSigner, RawSignerError, SigningAlg},
    time_stamp::TimeStampProvider,
};

/// Implements `RawSigner` trait using `fips204`` crate's implementation of
/// FIPS 204 Module-Lattice-Based Digital Signature Standard
pub struct Fips204Signer {
    #[allow(dead_code)]
    cert_chain: Vec<Vec<u8>>,
    cert_chain_len: usize,

    signing_key: SigningKey,

    time_stamp_service_url: Option<String>,
    time_stamp_size: usize,
}


pub enum SigningKey {
    MlDsa44(ml_dsa_44::PrivateKey),
    MlDsa65(ml_dsa_65::PrivateKey),
    MlDsa87(ml_dsa_87::PrivateKey),
}

impl SigningKey {
    fn try_sign(&self, bytes: &[u8]) -> Result<Vec<u8>, &str> {
        match self {
            SigningKey::MlDsa44(private_key) => private_key.try_sign(bytes, &[]).map(|s| s.to_vec()),
            SigningKey::MlDsa65(private_key) => private_key.try_sign(bytes, &[]).map(|s| s.to_vec()),
            SigningKey::MlDsa87(private_key) => private_key.try_sign(bytes, &[]).map(|s| s.to_vec())
        }
    }
}

pub enum Fips204SigningAlg {
    MlDsa44,
    MlDsa65,
    MlDsa87
}

impl Fips204Signer {
    pub(crate) fn from_cert_chain_and_private_key(
        cert_chain: &[u8],
        private_key: &[u8],
        algorithm: SigningAlg,
        time_stamp_service_url: Option<String>,
    ) -> Result<Self, RawSignerError> {
        let cert_chain = Pem::iter_from_buffer(cert_chain)
            .map(|r| match r {
                Ok(pem) => Ok(pem.contents),
                Err(e) => Err(e),
            })
            .collect::<Result<Vec<Vec<u8>>, PEMError>>()
            .map_err(|e| RawSignerError::InvalidSigningCredentials(e.to_string()))?;

        let cert_chain_len = cert_chain.iter().fold(0usize, |sum, c| sum + c.len());

        let private_key_pem = std::str::from_utf8(private_key).map_err(|e| {
            RawSignerError::InvalidSigningCredentials(format!("invalid private key: {e}"))
        })?;

        let doc = SecretDocument::from_pkcs8_pem(private_key_pem).map_err(|e| {
            RawSignerError::InvalidSigningCredentials(format!(
                "invalid private key: {e}"
            ))
        })?;
        
        let pki = pkcs8::PrivateKeyInfo::from_der(doc.as_bytes()).unwrap();

        let (signing_key, alg) = match algorithm {
            SigningAlg::MlDsa44 => {
                pki.algorithm.assert_algorithm_oid(ObjectIdentifier::from_str("2.16.840.1.101.3.4.3.17").unwrap()).unwrap();
                let mut key_buf = [0u8; ml_dsa_44::SK_LEN];
                key_buf.copy_from_slice(pki.private_key);
                let key = ml_dsa_44::PrivateKey::try_from_bytes(key_buf).map_err(|e| {
                    RawSignerError::InvalidSigningCredentials(format!(
                        "invalid ML-DSA-44 private key: {e}"
                    ))
                })?;
                (SigningKey::MlDsa44(key), Fips204SigningAlg::MlDsa44)
            }
            SigningAlg::MlDsa65 => {
                pki.algorithm.assert_algorithm_oid(ObjectIdentifier::from_str("2.16.840.1.101.3.4.3.18").unwrap()).unwrap();
                let mut key_buf = [0u8; ml_dsa_65::SK_LEN];
                key_buf.copy_from_slice(pki.private_key);
                let key = ml_dsa_65::PrivateKey::try_from_bytes(key_buf).map_err(|e| {
                    RawSignerError::InvalidSigningCredentials(format!(
                        "invalid ML-DSA-65 private key: {e}"
                    ))
                })?;
                (SigningKey::MlDsa65(key), Fips204SigningAlg::MlDsa65)
            }
            SigningAlg::MlDsa87 => {
                pki.algorithm.assert_algorithm_oid(ObjectIdentifier::from_str("2.16.840.1.101.3.4.3.19").unwrap()).unwrap();
                let mut key_buf = [0u8; ml_dsa_87::SK_LEN];
                key_buf.copy_from_slice(pki.private_key);
                let key = ml_dsa_87::PrivateKey::try_from_bytes(key_buf).map_err(|e| {
                    RawSignerError::InvalidSigningCredentials(format!(
                        "invalid ML-DSA-87 private key: {e}"
                    ))
                })?;
                (SigningKey::MlDsa87(key), Fips204SigningAlg::MlDsa87)
            }
            _ => return Err(RawSignerError::InvalidSigningCredentials(
                    "Unsupported algorithm".to_string(),
                ))
            
        };
        Ok(Fips204Signer {
            cert_chain,
            cert_chain_len,

            signing_key,

            time_stamp_service_url,
            time_stamp_size: 10000,
            // TO DO: Call out to time stamp service to get actual time stamp and use that size?
        })
    }
}

impl RawSigner for Fips204Signer {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {

        Ok(self
            .signing_key
            .try_sign(data)
            .map_err(|e| RawSignerError::InternalError(format!("signature error: {e}")))?
            .to_vec())
    }

    fn alg(&self) -> SigningAlg {
        match &self.signing_key {
            SigningKey::MlDsa44(_) => SigningAlg::MlDsa44,
            SigningKey::MlDsa65(_) => SigningAlg::MlDsa65,
            SigningKey::MlDsa87(_) => SigningAlg::MlDsa87,
        }
    }

    fn reserve_size(&self) -> usize {
        1024 + self.cert_chain_len + self.time_stamp_size
    }

    fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
        Ok(self.cert_chain.clone())
    }
}

impl TimeStampProvider for Fips204Signer {
    fn time_stamp_service_url(&self) -> Option<String> {
        self.time_stamp_service_url.clone()
    }
}
