use std::str::FromStr;

use bcder::Oid;
use der::Decode;
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87, traits::*};
use x509_parser::{prelude::FromDer, public_key::PublicKey, x509::SubjectPublicKeyInfo};

use crate::{
    crypto::raw_signature::{RawSignatureValidationError, RawSignatureValidator},
    SigningAlg::MlDsa44,
};

/// An `Fips204Validator` can validate raw signatures with one of the FIPS-204
/// signature algorithms.
pub enum Fips204Validator {
    /// ML-DSA-44
    MlDsa44,

    /// ML-DSA-65
    MlDsa65,

    /// ML-DSA-87
    MlDsa87,
}

impl RawSignatureValidator for Fips204Validator {
    fn validate(
        &self,
        sig: &[u8],
        data: &[u8],
        public_key: &[u8],
    ) -> Result<(), RawSignatureValidationError> {
        let (_, public_key) = SubjectPublicKeyInfo::from_der(public_key)
            .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;

        let public_key = public_key
            .parsed()
            .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;

        let PublicKey::Unknown(public_key) = public_key else {
            return Err(RawSignatureValidationError::InvalidPublicKey);
        };

        let v = match self {
            Fips204Validator::MlDsa44 => {
                let pk_buf = public_key
                    .try_into()
                    .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;
                let key = ml_dsa_44::PublicKey::try_from_bytes(pk_buf)
                    .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;
                let sig_buf = sig
                    .try_into()
                    .map_err(|_| RawSignatureValidationError::InvalidSignature)?;
                key.verify(&data, sig_buf, &[])
            }
            Fips204Validator::MlDsa65 => {
                let pk_buf = public_key
                    .try_into()
                    .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;
                let key = ml_dsa_65::PublicKey::try_from_bytes(pk_buf)
                    .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;
                let sig_buf = sig
                    .try_into()
                    .map_err(|_| RawSignatureValidationError::InvalidSignature)?;
                key.verify(&data, sig_buf, &[])
            }
            Fips204Validator::MlDsa87 => {
                let pk_buf = public_key
                    .try_into()
                    .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;
                let key = ml_dsa_87::PublicKey::try_from_bytes(pk_buf)
                    .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;
                let sig_buf = sig
                    .try_into()
                    .map_err(|_| RawSignatureValidationError::InvalidSignature)?;
                key.verify(&data, sig_buf, &[])
            }
        };
        if v {
            Ok(())
        } else {
            Err(RawSignatureValidationError::SignatureMismatch)
        }
    }
}
