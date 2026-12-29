use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt::Write;

use bstr::ByteSlice;
use const_oid::db::{rfc5911, rfc5912, rfc6268};
use const_oid::{AssociatedOid, ObjectIdentifier};
use der_parser::asn1_rs::{Set, Tag, ToDer, UtcTime};
use digest::Digest;
use itertools::Itertools;
use md2::Md2;
use md5::Md5;
use protobuf::MessageField;
use rustc_hash::FxHashMap;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

use x509_parser::der_parser::num_bigint::BigUint;
use x509_parser::x509::{AlgorithmIdentifier, X509Name};

#[cfg(feature = "logging")]
use log::error;

use crate::modules::protos;
use crate::modules::utils::asn1::{
    Attribute, Certificate, ContentInfo, DigestInfo, SignedData, SignerInfo,
    SpcIndirectDataContent, SpcSpOpusInfo, TstInfo, oid,
    oid_to_object_identifier, oid_to_str,
};
use crate::modules::utils::crypto::PublicKey;

/// Error returned by [`AuthenticodeParser::parse`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParseError {
    /// The signature data is not valid [`ContentInfo`].
    InvalidContentInfo,

    /// The content type is not signed data (1.2.840.113549.1.7.2)
    InvalidContentType(String),

    /// The content info is not valid [`SignedData`].
    InvalidSignedData,

    /// The version of [`SignedData`] is not 1.
    InvalidSignedDataVersion(i32),

    /// The number of digest algorithms is not 1.
    InvalidNumDigestAlgorithms(usize),

    /// The encapsulated content type does not match
    /// [`SPC_INDIRECT_DATA_OBJID`].
    InvalidEncapsulatedContentType(String),

    /// The encapsulated content is not valid [`SpcIndirectDataContent`].
    InvalidSpcIndirectDataContent,

    /// The number of signer infos is not 1.
    InvalidNumSignerInfo,

    /// The `contentType` authenticated attribute is missing.
    MissingContentTypeAuthenticatedAttribute,

    /// The attribute containing the Authenticode digest is
    /// missing.
    MissingAuthenticodeDigest,

    /// The Authenticode digest algorithm is invalid.
    InvalidDigestAlgorithm,
}

/// Trait implemented by any type that is able to compute the Authenticode
/// hash for a PE file.
pub trait AuthenticodeHasher {
    /// Computes the Authenticode digest.
    ///
    /// The `digest` argument is any type implementing the [`digest::Update`]
    /// trait, like [`Md5`], [`Sha1`] and [`Sha256`]. It should be newly created
    /// digest that hasn't being updated with any data yet. When this function
    /// returns the digest's output is the Authenticode hash.
    ///
    /// Returns `None` if the hash can't be computed. In that case the digest
    /// may have been updated with only a part of the data, and its output
    /// must not be used.
    fn hash(&self, digest: &mut dyn digest::Update) -> Option<()>;
}

/// Cache with the results of verifying that a certificate was signed by
/// another one.
///
/// Keys are the DER encodings of the signed certificate and its signer, in
/// that order. The value is `true` if the signature in the signed certificate
/// was produced with the signer's key.
type CertVerificationCache<'a> = FxHashMap<(&'a [u8], &'a [u8]), bool>;

/// Parses Authenticode signatures in a PE or MSI file.
///
/// Reuse a single instance across multiple `WIN_CERTIFICATE` entries of the
/// same file so the file digest cache, certificate verification cache, and
/// total signature limit are shared.
///
/// Some resources for understanding Authenticode signatures:
/// - <https://blog.trailofbits.com/2020/05/27/verifying-windows-binaries-without-windows/>
/// - <https://docs.clamav.net/appendix/Authenticode.html>
/// - <https://download.microsoft.com/download/9/c/5/9c5b2167/8017-4bae-9fde-d599bac8184a/authenticode_pe.docx>
pub struct AuthenticodeParser<'a> {
    digest_cache: FxHashMap<ObjectIdentifier, Option<Vec<u8>>>,
    cert_cache: CertVerificationCache<'a>,
    remaining_sigs: usize,
}

impl Default for AuthenticodeParser<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> AuthenticodeParser<'a> {
    /// Maximum nesting depth for `MS_SPC_NESTED_SIGNATURE` attributes.
    const MAX_NESTED_DEPTH: usize = 8;

    /// Maximum total Authenticode signatures extracted from a single file.
    const MAX_TOTAL_SIGNATURES: usize = 32;

    /// Maximum countersignatures verified per `SignerInfo`.
    const MAX_COUNTERSIGNATURES: usize = 32;

    /// Maximum certificates retained on a single `AuthenticodeSignature`.
    const MAX_CERTIFICATES_PER_SIG: usize = 256;

    /// Creates a new [`AuthenticodeParser`].
    pub fn new() -> Self {
        Self {
            digest_cache: FxHashMap::default(),
            cert_cache: CertVerificationCache::default(),
            remaining_sigs: Self::MAX_TOTAL_SIGNATURES,
        }
    }

    /// Parses Authenticode signatures from DER-encoded bytes.
    pub fn parse(
        &mut self,
        input: &'a [u8],
        authenticode_hasher: &impl AuthenticodeHasher,
    ) -> Result<Vec<AuthenticodeSignature<'a>>, ParseError> {
        if self.remaining_sigs == 0 {
            return Ok(Vec::new());
        }

        let content_info = ContentInfo::from_ber(input)
            .map_err(|_| ParseError::InvalidContentInfo)?;

        self.parse_content_info(content_info, authenticode_hasher, 0)
    }

    fn parse_content_info(
        &mut self,
        content_info: ContentInfo<'a>,
        authenticode_hasher: &impl AuthenticodeHasher,
        depth: usize,
    ) -> Result<Vec<AuthenticodeSignature<'a>>, ParseError> {
        if depth > Self::MAX_NESTED_DEPTH || self.remaining_sigs == 0 {
            return Ok(Vec::new());
        }
        self.remaining_sigs -= 1;

        if content_info.content_type != rfc5911::ID_SIGNED_DATA {
            return Err(ParseError::InvalidContentType(
                content_info.content_type.to_string(),
            ));
        }

        let mut signed_data: SignedData = content_info
            .content
            .try_into()
            .map_err(|_| ParseError::InvalidSignedData)?;

        if signed_data.version != 1 {
            return Err(ParseError::InvalidSignedDataVersion(
                signed_data.version,
            ));
        }

        // According to the specification, SignedData must contain exactly one
        // digest algorithm, and it must match the one specified in SignerInfo.
        if signed_data.digest_algorithms.len() != 1 {
            return Err(ParseError::InvalidNumDigestAlgorithms(
                signed_data.digest_algorithms.len(),
            ));
        }

        // The content in `SignedData` must be a `SpcIndirectDataContent`
        // structure.
        if signed_data.content_info.content_type
            != oid::MS_SPC_INDIRECT_DATA_OBJID
        {
            return Err(ParseError::InvalidEncapsulatedContentType(
                signed_data.content_info.content_type.to_string(),
            ));
        }

        // According to the Authenticode specification there's exactly one
        // signer info, take it.
        let signer_info = match signed_data.signer_infos.pop() {
            Some(si) => si,
            None => return Err(ParseError::InvalidNumSignerInfo),
        };

        let digest_algorithm =
            match oid_to_object_identifier(signer_info.digest_algorithm.oid())
            {
                Ok(oid) => oid,
                Err(_) => return Err(ParseError::InvalidDigestAlgorithm),
            };

        // No signer infos after taking the only one.
        if !signed_data.signer_infos.is_empty() {
            return Err(ParseError::InvalidNumSignerInfo);
        }

        // `SignerInfo` must have a signed attribute that contains the
        // Authenticode digest. This attribute is identified by OID
        // 1.2.840.113549.1.9.4.
        let signer_info_digest = match signer_info
            .get_signed_attr(&rfc5911::ID_MESSAGE_DIGEST)
            .map(|value| value.data.as_bytes())
        {
            Some(md) => md,
            None => return Err(ParseError::MissingAuthenticodeDigest),
        };

        if signer_info.get_signed_attr(&rfc5911::ID_CONTENT_TYPE).is_none() {
            return Err(ParseError::MissingContentTypeAuthenticatedAttribute);
        }

        // `SignerInfo` can have a signed attribute that contains information
        // about the signed program in a `SpcSpOpusInfo` struct.
        let opus_info: Option<SpcSpOpusInfo> = signer_info
            .get_signed_attr(&oid::MS_SPC_OPUS_INFO)
            .and_then(|value| value.try_into().ok());

        let signed_data_raw = signed_data.content_info.content.data;

        // Extract the `SpcIndirectDataContent` structure from `SignedData`.
        let indirect_data: SpcIndirectDataContent =
            match signed_data.content_info.content.try_into() {
                Ok(idc) => idc,
                Err(_) => {
                    return Err(ParseError::InvalidSpcIndirectDataContent);
                }
            };

        // Extract all the certificates contained in `SignedData`, more
        // certificates from countersignatures will be added later to this
        // vector (capped at `MAX_CERTIFICATES_PER_SIG`).
        let mut certificates: Vec<Certificate> = signed_data.certificates;

        let mut nested_signatures = Vec::new();
        let mut countersignatures = Vec::new();
        let mut remaining_countersigs = Self::MAX_COUNTERSIGNATURES;

        // Every countersignature carries a digest of `signer_info.signature`.
        // Cache the hash per digest algorithm so the signature value is hashed
        // at most once per algorithm regardless of how many countersignatures
        // are present.
        let mut signature_digests =
            MessageDigestCache::new(signer_info.signature);

        for attr in signer_info.unsigned_attrs.iter() {
            match attr.attr_type {
                // SignerInfo can have an unsigned attribute containing nested
                // Authenticode signatures. This attribute is identified by
                // OID 1.3.6.1.4.1.311.2.4.1 and its values are `ContentInfo`
                // structures. Usually, this attribute has a single value, but
                // some files, like 6234f03abab2800e7c04aab51ac2dc33 have more
                // than one. Windows doesn't seem to recognize the signature
                // stored in the second value, but we extract it and expose it
                // anyway.
                oid::MS_SPC_NESTED_SIGNATURE
                    if depth < Self::MAX_NESTED_DEPTH =>
                {
                    for value in &attr.attr_values {
                        if self.remaining_sigs == 0 {
                            break;
                        }
                        if let Ok(content_info) = value.try_into() {
                            if let Ok(nested) = self.parse_content_info(
                                content_info,
                                authenticode_hasher,
                                depth + 1,
                            ) {
                                nested_signatures.extend(nested);
                            }
                        } else {
                            self.remaining_sigs -= 1;
                        }
                    }
                }
                oid::MS_COUNTERSIGN => {
                    self.parse_ms_countersignature_attr(
                        &mut signature_digests,
                        attr,
                        &mut certificates,
                        &mut countersignatures,
                        &mut remaining_countersigs,
                    );
                }
                rfc5911::ID_COUNTERSIGNATURE => {
                    self.parse_pkcs9_countersignature_attr(
                        &mut signature_digests,
                        attr,
                        &mut certificates,
                        &mut countersignatures,
                        &mut remaining_countersigs,
                    );
                }
                _ => {}
            }
        }

        // Compute the Authenticode hash at most once per digest algorithm
        // instead of re-hashing the entire PE/MSI for every nested signature.
        // The cached value is `None` if the hash could not be computed, in
        // which case the digest has been updated only partially, or not at
        // all, and must not be used.
        let canonical_alg = match digest_algorithm {
            rfc5912::ID_MD_2 | rfc5912::MD_2_WITH_RSA_ENCRYPTION => {
                rfc5912::ID_MD_2
            }
            rfc5912::ID_MD_5 | rfc5912::MD_5_WITH_RSA_ENCRYPTION => {
                rfc5912::ID_MD_5
            }
            rfc5912::ID_SHA_1
            | rfc5912::SHA_1_WITH_RSA_ENCRYPTION
            | oid::SHA1_WITH_RSA_ENCRYPTION_OBSOLETE => rfc5912::ID_SHA_1,
            rfc5912::ID_SHA_256 | rfc5912::SHA_256_WITH_RSA_ENCRYPTION => {
                rfc5912::ID_SHA_256
            }
            rfc5912::ID_SHA_384 | rfc5912::SHA_384_WITH_RSA_ENCRYPTION => {
                rfc5912::ID_SHA_384
            }
            rfc5912::ID_SHA_512 | rfc5912::SHA_512_WITH_RSA_ENCRYPTION => {
                rfc5912::ID_SHA_512
            }
            _ => {
                #[cfg(feature = "logging")]
                error!("unknown digest algorithm: {:?}", digest_algorithm);
                return Err(ParseError::InvalidDigestAlgorithm);
            }
        };

        let computed_authenticode_hash = self
            .digest_cache
            .entry(canonical_alg)
            .or_insert_with(|| match canonical_alg {
                rfc5912::ID_MD_2 => {
                    let mut md2 = Md2::default();
                    authenticode_hasher.hash(&mut md2)?;
                    Some(md2.finalize().to_vec())
                }
                rfc5912::ID_MD_5 => {
                    let mut md5 = Md5::default();
                    authenticode_hasher.hash(&mut md5)?;
                    Some(md5.finalize().to_vec())
                }
                rfc5912::ID_SHA_1 => {
                    let mut sha1 = Sha1::default();
                    authenticode_hasher.hash(&mut sha1)?;
                    Some(sha1.finalize().to_vec())
                }
                rfc5912::ID_SHA_256 => {
                    let mut sha256 = Sha256::default();
                    authenticode_hasher.hash(&mut sha256)?;
                    Some(sha256.finalize().to_vec())
                }
                rfc5912::ID_SHA_384 => {
                    let mut sha384 = Sha384::default();
                    authenticode_hasher.hash(&mut sha384)?;
                    Some(sha384.finalize().to_vec())
                }
                rfc5912::ID_SHA_512 => {
                    let mut sha512 = Sha512::default();
                    authenticode_hasher.hash(&mut sha512)?;
                    Some(sha512.finalize().to_vec())
                }
                _ => unreachable!(),
            })
            .clone();

        let authenticode_digest = indirect_data.message_digest;

        // The Authenticode signature is verified if:
        //
        // * The hash stored in the Authenticode signature matches the actual
        //   hash that we computed by ourselves. If the hash could not be
        //   computed the signature is not verified.
        // * The content of the `SignedData` structure (which contains the
        //   authenticode hash) has not been tampered. This is verified by
        //   comparing the hash of the content with the one stored in the
        //   signed attribute MESSAGE_DIGEST stored in `SignerInfo`.
        // * The `SignerInfo` struct has not been tampered, which is verified
        //   by `verify_signer_info`.
        //
        let verified = computed_authenticode_hash.as_deref()
            == Some(authenticode_digest.digest)
            && verify_message_digest(
                &signer_info.digest_algorithm,
                signed_data_raw,
                signer_info_digest,
            )
            && verify_signer_info(
                &signer_info,
                certificates.as_slice(),
                &mut self.cert_cache,
            );

        let mut signatures = Vec::with_capacity(nested_signatures.len() + 1);

        let (program_name, more_info) = match opus_info {
            Some(SpcSpOpusInfo { program_name, more_info }) => {
                (program_name, more_info)
            }
            None => (None, None),
        };

        signatures.push(AuthenticodeSignature {
            computed_authenticode_hash: computed_authenticode_hash
                .unwrap_or_default(),
            program_name,
            more_info,
            authenticode_digest,
            signer_info,
            signer_info_digest,
            countersignatures,
            certificates,
            verified,
        });

        signatures.append(&mut nested_signatures);

        Ok(signatures)
    }

    fn parse_ms_countersignature_attr(
        &mut self,
        signature_digests: &mut MessageDigestCache<'a>,
        attr: &Attribute<'a>,
        certificates: &mut Vec<Certificate<'a>>,
        countersignatures: &mut Vec<AuthenticodeCountersign<'a>>,
        remaining_countersigs: &mut usize,
    ) {
        for value in &attr.attr_values {
            if *remaining_countersigs == 0 {
                break;
            }
            *remaining_countersigs -= 1;

            let ci: ContentInfo = match value.try_into() {
                Ok(ci) => ci,
                Err(_) => continue,
            };

            let sd: SignedData = match ci.content.try_into() {
                Ok(sd) => sd,
                Err(_) => continue,
            };

            let remaining_certs = Self::MAX_CERTIFICATES_PER_SIG
                .saturating_sub(certificates.len());
            certificates
                .extend(sd.certificates.into_iter().take(remaining_certs));

            let cs_si = match sd.signer_infos.first() {
                Some(cs_si) => cs_si,
                None => continue,
            };

            // Countersignatures are unsigned attributes, so anyone can append
            // a bogus one without invalidating the signature. Skip entries
            // that can't be parsed instead of discarding the signature itself.
            let Some(mut countersignature) =
                Self::pkcs9_countersignature(cs_si, certificates.len())
            else {
                continue;
            };

            let tst =
                match TstInfo::from_ber(sd.content_info.content.as_bytes()) {
                    Ok(tst_info) => tst_info,
                    Err(_) => continue,
                };

            countersignature.digest_alg = oid_to_str(tst.hash_algorithm.oid());
            countersignature.digest = tst.hashed_message;

            // The signing time attribute is optional, and many files don't
            // have it. The time in the timestamp token is always present.
            if let Some(time) =
                tst.gen_time.and_then(|t| t.utc_datetime().ok())
            {
                countersignature.signing_time = Some(time.unix_timestamp());
            }

            let Some(cs_si_digest) = cs_si
                .get_signed_attr(&rfc5911::ID_MESSAGE_DIGEST)
                .map(|value| value.data.as_bytes())
            else {
                continue;
            };

            countersignature.verified = signature_digests
                .verify(&tst.hash_algorithm, tst.hashed_message)
                && verify_message_digest(
                    &cs_si.digest_algorithm,
                    sd.content_info.content.as_bytes(),
                    cs_si_digest,
                )
                && verify_signer_info(
                    cs_si,
                    certificates.as_slice(),
                    &mut self.cert_cache,
                );

            countersignatures.push(countersignature);
        }
    }

    fn parse_pkcs9_countersignature_attr(
        &mut self,
        signature_digests: &mut MessageDigestCache<'a>,
        attr: &Attribute<'a>,
        certificates: &mut Vec<Certificate<'a>>,
        countersignatures: &mut Vec<AuthenticodeCountersign<'a>>,
        remaining_countersigs: &mut usize,
    ) {
        for value in &attr.attr_values {
            if *remaining_countersigs == 0 {
                break;
            }
            *remaining_countersigs -= 1;

            if let Ok(cs_si) = value.try_into() {
                // Skip countersignatures that can't be parsed; see
                // `parse_ms_countersignature_attr`.
                let Some(mut countersignature) =
                    Self::pkcs9_countersignature(&cs_si, certificates.len())
                else {
                    continue;
                };

                countersignature.verified = signature_digests
                    .verify(&cs_si.digest_algorithm, countersignature.digest)
                    && verify_signer_info(
                        &cs_si,
                        certificates.as_slice(),
                        &mut self.cert_cache,
                    );

                countersignatures.push(countersignature);
            }
        }
    }

    fn pkcs9_countersignature(
        si: &SignerInfo<'a>,
        num_certificates: usize,
    ) -> Option<AuthenticodeCountersign<'a>> {
        let mut digest = None;
        let mut signing_time = None;

        for attr in &si.signed_attrs {
            match attr.attr_type {
                rfc6268::ID_MESSAGE_DIGEST => {
                    digest = attr.attr_values.first().map(|v| v.data);
                }
                rfc6268::ID_SIGNING_TIME => {
                    signing_time = attr
                        .attr_values
                        .first()
                        .and_then(|v| v.try_into().ok())
                        .and_then(|t: UtcTime| t.utc_adjusted_datetime().ok())
                        .map(|t| t.unix_timestamp());
                }
                _ => {}
            }
        }

        let digest = digest?;

        Some(AuthenticodeCountersign {
            issuer: si.issuer.clone(),
            serial_number: si.serial_number.clone(),
            num_certificates,
            digest_alg: oid_to_str(si.digest_algorithm.oid()),
            digest,
            signing_time,
            verified: false,
        })
    }
}

pub struct AuthenticodeCountersign<'a> {
    /// Issuer and serial number of the certificate that produced the
    /// countersignature, as stated in its [`SignerInfo`].
    issuer: X509Name<'a>,
    serial_number: BigUint,
    /// Number of certificates that were known when the countersignature was
    /// verified. Certificates are only appended to the list, so the first
    /// `num_certificates` items in [`AuthenticodeSignature::certificates`]
    /// are exactly those that `verify_signer_info` had at its disposal.
    num_certificates: usize,
    digest_alg: Cow<'static, str>,
    digest: &'a [u8],
    signing_time: Option<i64>,
    verified: bool,
}

pub struct AuthenticodeSignature<'a> {
    signer_info: SignerInfo<'a>,
    signer_info_digest: &'a [u8],
    authenticode_digest: DigestInfo<'a>,
    certificates: Vec<Certificate<'a>>,
    countersignatures: Vec<AuthenticodeCountersign<'a>>,
    program_name: Option<String>,
    more_info: Option<String>,
    computed_authenticode_hash: Vec<u8>,
    verified: bool,
}

impl<'a> AuthenticodeSignature<'a> {
    /// Get the Authenticode hash stored in the PE file.
    #[inline]
    pub fn stored_authenticode_hash(&self) -> &[u8] {
        self.authenticode_digest.digest
    }

    /// Get the Authenticode hash computed by ourselves.
    #[inline]
    pub fn computed_authenticode_hash(&self) -> &[u8] {
        self.computed_authenticode_hash.as_slice()
    }

    /// Get the name of the Authenticode hash algorithm.
    pub fn authenticode_hash_algorithm(&self) -> Cow<'static, str> {
        oid_to_str(self.authenticode_digest.algorithm.oid())
    }

    #[inline]
    pub fn signer_info_digest_alg(&self) -> Cow<'static, str> {
        oid_to_str(self.signer_info.digest_algorithm.oid())
    }

    #[inline]
    pub fn signer_info_digest(&self) -> String {
        hex::encode(self.signer_info_digest)
    }

    #[inline]
    pub fn certificates(&self) -> &[Certificate<'a>] {
        self.certificates.as_slice()
    }

    #[inline]
    pub fn chain(&self) -> impl Iterator<Item = &Certificate<'a>> {
        CertificateChain::new(
            self.certificates(),
            find_signing_cert(
                self.certificates(),
                self.issuer(),
                &self.signer_info.serial_number,
            ),
        )
    }

    #[inline]
    pub fn countersignatures(
        &self,
    ) -> impl Iterator<Item = &AuthenticodeCountersign<'a>> {
        self.countersignatures.iter()
    }

    pub fn issuer(&self) -> &X509Name<'a> {
        &self.signer_info.issuer
    }

    /// Returns `true` if the [`AuthenticodeSignature`] is valid.
    ///
    /// A valid Authenticode signature must comply with the following
    /// requisites:
    ///
    /// * The Authenticode hash included in the file (in the `message_digest`
    ///   field of [`SpcIndirectDataContent`]) must match the hash computed by
    ///   ourselves using [`PE::authenticode_hash`]. This ensures that the file
    ///   has not been modified.
    ///
    /// * The message digest stored the signed attribute
    ///   [`rfc6268::ID_MESSAGE_DIGEST`] of [`SignerInfo`], must match the one
    ///   computed by ourselves by hashing the `econtent` field in
    ///   [`EncapsulatedContentInfo`]. This ensures that the Authenticode hash
    ///   included in the file has not been tampered.
    ///
    /// * The signature in [`SignerInfo`] must be valid. This signature is the
    ///   result of signing the hash of the DER encoding of the signed
    ///   attributes in [`SignerInfo`] with the private key of the signing
    ///   certificate. We compute this hash by ourselves, and then use the
    ///   public key included in the signing certificate to verify that the
    ///   signature is valid. This ensures that the signed attributes in
    ///   [`SignerInfo`], including the message digest has not been tampered.
    ///
    /// * The certificate that signed the [`SignerInfo`] struct must be valid,
    ///   which implies that the chain of trust for that certificate must be
    ///   validated, until we found a self-signed certificate or a certificate
    ///   that is not included in the PE file. This last certificate is always
    ///   considered valid.
    pub fn verified(&self) -> bool {
        self.verified
    }
}

impl From<&AuthenticodeSignature<'_>> for protos::pe::Signature {
    fn from(value: &AuthenticodeSignature) -> Self {
        let mut sig = protos::pe::Signature::new();

        sig.set_digest(hex::encode(value.stored_authenticode_hash()));
        sig.set_digest_alg(value.authenticode_hash_algorithm().into_owned());
        sig.set_file_digest(hex::encode(value.computed_authenticode_hash()));
        sig.set_verified(value.verified());

        sig.certificates.extend(
            value.certificates().iter().map(protos::pe::Certificate::from),
        );

        for cs in value.countersignatures() {
            let mut pbcs = protos::pe::CounterSignature::from(cs);
            // The chain is built with the certificates that were available
            // when the countersignature was verified. Certificates added
            // later were not taken into account for computing `verified`,
            // so they must not appear in the chain either.
            let certs = &value.certificates()[..cs.num_certificates];
            pbcs.chain = CertificateChain::new(
                certs,
                find_signing_cert(certs, &cs.issuer, &cs.serial_number),
            )
            .map(protos::pe::Certificate::from)
            .collect();
            sig.countersignatures.push(pbcs);
        }

        sig.set_number_of_certificates(
            sig.certificates.len().try_into().unwrap(),
        );

        sig.set_number_of_countersignatures(
            sig.countersignatures.len().try_into().unwrap(),
        );

        let mut signer_info = protos::pe::SignerInfo::new();

        signer_info
            .set_digest_alg(value.signer_info_digest_alg().into_owned());

        signer_info.set_digest(value.signer_info_digest());

        if let Some(program_name) = &value.program_name {
            signer_info.set_program_name(program_name.clone())
        }

        if let Some(more_info) = &value.more_info {
            signer_info.set_more_info(more_info.clone())
        }

        signer_info
            .chain
            .extend(value.chain().map(protos::pe::Certificate::from));

        sig.signer_info = MessageField::from(Some(signer_info));

        // Some fields from the first certificate in the chain are replicated
        // in the `pe::Signature` structure for backward compatibility. The
        // `chain` field in `SignerInfo` didn't exist in previous versions of
        // YARA.
        if let Some(signer_info) = sig.signer_info.as_ref()
            && let Some(cert) = signer_info.chain.first()
        {
            sig.version = cert.version;
            sig.thumbprint.clone_from(&cert.thumbprint);
            sig.issuer.clone_from(&cert.issuer);
            sig.subject.clone_from(&cert.subject);
            sig.serial.clone_from(&cert.serial);
            sig.not_after = cert.not_after;
            sig.not_before = cert.not_before;
            sig.algorithm.clone_from(&cert.algorithm);
            sig.algorithm_oid.clone_from(&cert.algorithm_oid);
        }

        sig
    }
}

impl From<&AuthenticodeCountersign<'_>> for protos::pe::CounterSignature {
    fn from(value: &AuthenticodeCountersign<'_>) -> Self {
        let mut cs = protos::pe::CounterSignature::new();

        cs.set_digest(hex::encode(value.digest));
        cs.set_digest_alg(value.digest_alg.to_string());
        cs.set_verified(value.verified);
        cs.sign_time = value.signing_time;

        cs
    }
}

impl From<&Certificate<'_>> for protos::pe::Certificate {
    fn from(value: &Certificate) -> Self {
        let mut cert = protos::pe::Certificate::new();

        // Versions are 0-based, add 1 for getting the actual version.
        cert.set_version(value.x509.tbs_certificate.version.0 as i64 + 1);
        cert.set_issuer(format_name(&value.x509.tbs_certificate.issuer));
        cert.set_subject(format_name(&value.x509.tbs_certificate.subject));
        cert.set_serial(value.x509.raw_serial_as_string());

        cert.set_algorithm_oid(format!(
            "{}",
            value.x509.signature_algorithm.algorithm
        ));

        cert.set_algorithm(
            oid_to_str(&value.x509.signature_algorithm.algorithm).into_owned(),
        );

        cert.set_thumbprint(value.thumbprint.clone());

        cert.set_not_before(
            value.x509.tbs_certificate.validity.not_before.timestamp(),
        );

        cert.set_not_after(
            value.x509.tbs_certificate.validity.not_after.timestamp(),
        );

        cert
    }
}

/// Produces a printable string for a x509 name.
///
/// The [`X509Name`] type implements the [`std::fmt::Display`] trait, but the
/// resulting string follows the [RFC 4514], resulting in something like:
///
/// ```text
/// CN=Thawte Timestamping CA,OU=Thawte Certification,O=Thawte, L=Durbanville,ST=Western Cape,C=ZA
/// ```
///
/// However, the format traditionally used by YARA is inherited from OpenSSL
/// and looks like:
///
/// ```text
/// /C=ZA/ST=Western Cape/L=Durbanville/O=Thawte/OU=Thawte Certification/ CN=Thawte Timestamping CA
/// ```
///
/// [RFC 4514]: https://datatracker.ietf.org/doc/html/rfc4514
fn format_name(name: &X509Name) -> String {
    let mut n = String::new();
    for rdn in name.iter_rdn() {
        write!(n, "/").unwrap();
        for atv in rdn.iter() {
            let key = oid_to_str(atv.attr_type());
            let attr_val = atv.attr_value();
            // Not using `atv.as_str()` because it doesn't take into account
            // the `Tag::TeletexString` case.
            let val = match attr_val.tag() {
                Tag::PrintableString => {
                    attr_val.as_printablestring().ok().map(|s| s.string())
                }
                Tag::Utf8String => {
                    attr_val.as_utf8string().ok().map(|s| s.string())
                }
                Tag::Ia5String => {
                    attr_val.as_ia5string().ok().map(|s| s.string())
                }
                Tag::TeletexString => {
                    attr_val.as_teletexstring().ok().map(|s| s.string())
                }
                _ => None,
            };
            match (key, val) {
                (key, Some(val)) => {
                    write!(n, "{key}=").unwrap();
                    for char in val.chars() {
                        n.write_char(char).unwrap();
                    }
                }
                (key, None) => {
                    write!(n, "{key}=#").unwrap();
                    for c in attr_val.data {
                        write!(n, "{c:02x}").unwrap();
                    }
                }
            }
        }
    }

    n
}

/// Given a hashing algorithm and a message, compute the message's hash
/// and compare it with `digest`. The function returns `true` if they match.
fn verify_message_digest(
    algorithm: &AlgorithmIdentifier,
    message: &[u8],
    digest: &[u8],
) -> bool {
    MessageDigestCache::new(message).verify(algorithm, digest)
}

/// Verifies digests of a message, hashing the message at most once per
/// hashing algorithm.
///
/// Used instead of [`verify_message_digest`] when the same message is verified
/// against multiple digests so the hashing cost does not grow with the number
/// of verifications.
struct MessageDigestCache<'a> {
    message: &'a [u8],
    digests: FxHashMap<ObjectIdentifier, Vec<u8>>,
}

impl<'a> MessageDigestCache<'a> {
    fn new(message: &'a [u8]) -> Self {
        Self { message, digests: FxHashMap::default() }
    }

    /// Given a hashing algorithm, compares the message's hash with `digest`
    /// and returns `true` if they match.
    fn verify(
        &mut self,
        algorithm: &AlgorithmIdentifier,
        digest: &[u8],
    ) -> bool {
        let oid = match oid_to_object_identifier(algorithm.oid()) {
            Ok(oid) => oid,
            Err(_) => return false,
        };
        match oid {
            rfc5912::ID_SHA_1
            | rfc5912::SHA_1_WITH_RSA_ENCRYPTION
            | oid::SHA1_WITH_RSA_ENCRYPTION_OBSOLETE => {
                self.verify_with::<Sha1>(digest)
            }
            rfc5912::ID_SHA_256 | rfc5912::SHA_256_WITH_RSA_ENCRYPTION => {
                self.verify_with::<Sha256>(digest)
            }
            rfc5912::ID_SHA_384 | rfc5912::SHA_384_WITH_RSA_ENCRYPTION => {
                self.verify_with::<Sha384>(digest)
            }
            rfc5912::ID_SHA_512 | rfc5912::SHA_512_WITH_RSA_ENCRYPTION => {
                self.verify_with::<Sha512>(digest)
            }
            rfc5912::ID_MD_2 | rfc5912::MD_2_WITH_RSA_ENCRYPTION => {
                self.verify_with::<Md2>(digest)
            }
            rfc5912::ID_MD_5 | rfc5912::MD_5_WITH_RSA_ENCRYPTION => {
                self.verify_with::<Md5>(digest)
            }
            _ => {
                #[cfg(feature = "logging")]
                error!("unknown digest algorithm: {:?}", algorithm.oid());
                false
            }
        }
    }

    /// Compares `digest` against the message's hash for algorithm `D`,
    /// computing and caching the hash on first use.
    fn verify_with<D: Digest + AssociatedOid>(
        &mut self,
        digest: &[u8],
    ) -> bool {
        if digest.len() != <D as Digest>::output_size() {
            return false;
        }
        let computed = self
            .digests
            .entry(D::OID)
            .or_insert_with(|| D::digest(self.message).to_vec());
        computed.as_slice() == digest
    }
}

/// Finds the certificate identified by the given issuer and serial number.
///
/// [`SignerInfo`] identifies the certificate that produced its signature with
/// the name of its issuer and its serial number. Serial numbers are unique
/// only among the certificates issued by the same CA, so the certificate that
/// matches both is preferred. However, names are compared byte by byte,
/// without the normalization described in RFC 5280, and a signature that
/// encodes the name of the issuer in a different way than the certificate
/// would be left without a signer. For that reason, when no certificate
/// matches both, the result is the first one with that serial number.
///
/// The verification of a `SignerInfo` and the certificate chain reported for
/// it must both rely on this function for finding the signer, and pass the
/// same list of certificates. Otherwise, a signature could be verified with
/// one certificate and attributed to a different one.
fn find_signing_cert<'a, 'b>(
    certs: &'b [Certificate<'a>],
    issuer: &X509Name<'_>,
    serial_number: &BigUint,
) -> Option<&'b Certificate<'a>> {
    let has_serial = |cert: &&Certificate<'_>| {
        cert.x509.tbs_certificate.serial.eq(serial_number)
    };
    certs
        .iter()
        .filter(has_serial)
        .find(|cert| cert.x509.tbs_certificate.issuer.eq(issuer))
        .or_else(|| certs.iter().find(has_serial))
}

/// Verifies that the [`SignerInfo`] struct is valid.
///
/// `SignerInfo` contains information about the signer of some data stored in
/// the content field of a [`SignedData`] structure. This information is stored
/// in signed and unsigned attributes of `SignerInfo`. Signed attributes are
/// protected from tampering by a digital signature, which is computed by
/// hashing the attributes first, and then signing the hash. The resulting
/// signature is added `SignerInfo` itself. This signature can be verified by
/// using the public key included in the certificate identified by
/// [`SignerInfo::issuer`] and [`SignerInfo::serial_number`].
///
/// This function makes sure that:
///
/// * The signature of `SignerInfo` is correct.
/// * The certificate that produced the signature for `SignerInfo` is also
///   correct.
///
/// The verification of the certificate includes the verification of the whole
/// certificate chain, until reaching a self-signed certificate or some
/// certificate that was signed by an "external" one (a certificate that is not
/// included in the PE). The result of verifying each link in the chain is
/// cached in `cert_cache` so shared links are verified only once.
fn verify_signer_info<'a>(
    si: &SignerInfo,
    certs: &[Certificate<'a>],
    cert_cache: &mut CertVerificationCache<'a>,
) -> bool {
    let digest_algorithm =
        match oid_to_object_identifier(si.digest_algorithm.oid()) {
            Ok(oid) => oid,
            Err(_) => return false,
        };

    // Search for the certificate that signed the digest.
    let signing_cert =
        match find_signing_cert(certs, &si.issuer, &si.serial_number) {
            Some(cert) => cert,
            None => return false,
        };

    // Obtain the public key included in the certificate.
    let spki = &signing_cert.x509.tbs_certificate.subject_pki;
    let key = match PublicKey::try_from(spki) {
        Ok(key) => key,
        Err(_) => return false,
    };

    // We need to compute the hash for the signed attributes. This is a hash of
    // the DER encoding of the attributes, however, the computation of the hash
    // is not straightforward. One may think that the hash can be computed over
    // the bytes in the PE file that correspond to the DER encoding of the
    // attributes, but that's not the case. In fact, the PE file doesn't
    // contain the exact byte sequence that must be hashed.
    //
    // This is the ASN.1 definition for the signed attributes:
    //
    //   SignedAttributes ::= SET SIZE (1..MAX) OF Attribute
    //
    // Normally, the raw bytes of an ASN.1 `SET` start with 0x31 (the tag
    // associated to sets), followed by the set size, and the set contents.
    // The raw bytes would be `0x31 [size] [content]`. But ASN.1 encoding is
    // context-sensitive, which means that the 0x31 tag can be missing if
    // SignedAttributes is used in a parent structure using implicit
    // tagging, for instance:
    //
    //  signedAttrs `[0]` IMPLICIT SignedAttributes OPTIONAL,
    //
    // Within the SignerInfo structure, the tag 0 identifies the signedAttrs
    // field, when this tag is found, the ASN.1 parser already knows that
    // a SignedAttributes follows, and it already knows that it's a SET,
    // therefore the 0x31 is not necessary. The raw bytes are:
    //
    // 0xA0 [size] [content]
    //
    // `0xA0` is the raw encoding for `[0]`.
    //
    // In resume, the PE file has:
    //
    // 0xA0 [size] [content]
    //
    // But the hash is computed for:
    //
    // 0x31 [size] [content]
    //
    let attrs_set = Set::new(Cow::Borrowed(si.raw_signed_attrs));

    let mut buf = Vec::new();
    attrs_set.write_der(&mut buf).unwrap();

    // Verify that the signature in `SignerInfo` is correct before walking the
    // certificate chain, so invalid signatures are rejected without verifying
    // parent certificates.
    let sig_verified = match digest_algorithm {
        rfc5912::ID_MD_2 | rfc5912::MD_2_WITH_RSA_ENCRYPTION => {
            key.verify_digest::<Md2>(Md2::digest(&buf), si.signature)
        }
        rfc5912::ID_MD_5 | rfc5912::MD_5_WITH_RSA_ENCRYPTION => {
            key.verify_digest::<Md5>(Md5::digest(&buf), si.signature)
        }
        rfc5912::ID_SHA_1
        | rfc5912::SHA_1_WITH_RSA_ENCRYPTION
        | oid::SHA1_WITH_RSA_ENCRYPTION_OBSOLETE => {
            key.verify_digest::<Sha1>(Sha1::digest(&buf), si.signature)
        }
        rfc5912::ID_SHA_256 | rfc5912::SHA_256_WITH_RSA_ENCRYPTION => {
            key.verify_digest::<Sha256>(Sha256::digest(&buf), si.signature)
        }
        rfc5912::ID_SHA_384 | rfc5912::SHA_384_WITH_RSA_ENCRYPTION => {
            key.verify_digest::<Sha384>(Sha384::digest(&buf), si.signature)
        }
        rfc5912::ID_SHA_512 | rfc5912::SHA_512_WITH_RSA_ENCRYPTION => {
            key.verify_digest::<Sha512>(Sha512::digest(&buf), si.signature)
        }
        _ => {
            #[cfg(feature = "logging")]
            error!("unknown digest algorithm: {:?}", digest_algorithm);
            false
        }
    };

    if !sig_verified {
        return false;
    }

    // Get a certificate chain that starts with the certificate that signed
    // the data that this SignerInfo refers to. This chain goes from the
    // signing certificate up in the chain of truth until a self-signed
    // certificate or some "external" certificate.
    let cert_chain = CertificateChain::new(certs, Some(signing_cert));

    // Make sure that whole certificate chain is valid.
    cert_chain.verify(cert_cache)
}

/// Represents a certificate chain.
///
/// A certificate chain starts with an initial certificate, and contains the
/// certificate that signed the initial certificate, the certificate that
/// signed the signer, and so on, until finding a self-signed certificate, or
/// a certificate that is signed by some external certificate that is not
/// contained in the PE file.
struct CertificateChain<'a, 'b> {
    certs: &'b [Certificate<'a>],
    /// Holds the next certificate that will be returned while iterating the
    /// certificate chain.
    next: Option<&'b Certificate<'a>>,
    /// Contains the certificates that have been returned while iterating the
    /// certificate chain. This prevents infinite loops while iterating chains
    /// that contains loops.
    ///
    /// Loops in the certificate chain are not common, but they are possible,
    /// file 147f2a24913f67e66c0fe70e6804efdd1a804e17ab66e8abc5a2e1f64a708a80
    /// contains a certificate with subject "AddTrust External CA Root" and
    /// issuer "UTN - DATACorp SGC", but there's a certificate with subject
    /// "UTN - DATACorp SGC" and issuer "AddTrust External CA Root". Curiously
    /// enough, these same entities are mentioned in multiple bug reports:
    ///
    /// https://redmine.lighttpd.net/issues/2562
    /// https://dev.gnupg.org/T2972
    seen: HashSet<&'a [u8]>,
}

impl<'a, 'b> CertificateChain<'a, 'b> {
    /// Creates a new certificate chain.
    ///
    /// This function receives a pool of certificates in the `certs` argument,
    /// and the initial certificate in the chain, which is the one returned by
    /// [`find_signing_cert`] for that same pool. If `first` is `None` the
    /// chain is empty.
    pub fn new(
        certs: &'b [Certificate<'a>],
        first: Option<&'b Certificate<'a>>,
    ) -> Self {
        Self { certs, next: first, seen: HashSet::new() }
    }

    /// Returns `true` if the certificate chain is valid.
    ///
    /// A certificate is considered valid if it is correctly signed by a parent
    /// certificate that is included in the PE file, and the parent certificate
    /// is also valid. The validation process goes up the chain of trust until
    /// finding a self-signed certificate or a certificate that is signed by
    /// some other certificate that is not included in the PE.
    ///
    /// When the last certificate in the chain is one that is signed by an
    /// external certificate (not included in the PE) no attempt is made to
    /// continue the validation by retrieving the external certificate from the
    /// operating system certificate store.
    ///
    /// The result for each `(signed, signer)` certificate pair is stored in
    /// `cache` so pairs that have already been verified are not verified again.
    pub fn verify(self, cache: &mut CertVerificationCache<'a>) -> bool {
        // Iterate over the chain taking a certificate and its signer on each
        // iteration.
        for (signed, signer) in self.tuple_windows() {
            let verified = *cache
                .entry((signed.x509.as_raw(), signer.x509.as_raw()))
                .or_insert_with(|| {
                    PublicKey::try_from(
                        &signer.x509.tbs_certificate.subject_pki,
                    )
                    .is_ok_and(|key| {
                        key.verify(
                            &signed.x509.signature_algorithm,
                            signed.x509.tbs_certificate.as_ref(),
                            signed.x509.signature_value.as_ref(),
                        )
                    })
                });
            if !verified {
                return false;
            }
        }

        true
    }
}

impl<'a, 'b> Iterator for CertificateChain<'a, 'b> {
    type Item = &'b Certificate<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let next = self.next;
        if let Some(next) = self.next {
            // If issuer == subject, the certificate is self-signed. In that
            // case we can't keep going up the chain.
            if next.x509.tbs_certificate.subject
                == next.x509.tbs_certificate.issuer
            {
                self.next = None
            } else {
                self.next = self
                    .certs
                    .iter()
                    // The next certificate must be the issuer of the
                    // current one...
                    .find(|c| {
                        c.x509.tbs_certificate.subject
                            == next.x509.tbs_certificate.issuer
                    })
                    // ... except if the issuer was already returned by the
                    // iterator, which indicates that the certificate chain
                    // contains a loop.
                    .filter(|c| {
                        self.seen
                            .insert(c.x509.tbs_certificate.subject.as_raw())
                    });
            }
        }
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use der_parser::asn1_rs::Oid;

    fn algorithm(oid: &ObjectIdentifier) -> AlgorithmIdentifier<'_> {
        AlgorithmIdentifier::new(Oid::new(Cow::Borrowed(oid.as_bytes())), None)
    }

    #[test]
    fn message_digest_cache() {
        let message = b"yara-x";
        let md2 = Md2::digest(message);
        let sha256 = Sha256::digest(message);

        let mut cache = MessageDigestCache::new(message);

        // Wrong-length digest returns false without hashing.
        let md2_alg = algorithm(&rfc5912::ID_MD_2);
        assert!(!cache.verify(&md2_alg, sha256.as_slice()));
        assert_eq!(cache.digests.len(), 0);

        for oid in [rfc5912::ID_MD_2, rfc5912::MD_2_WITH_RSA_ENCRYPTION] {
            let alg = algorithm(&oid);
            assert!(cache.verify(&alg, md2.as_slice()));
            assert!(!cache.verify(&alg, &[0; 16]));
            assert!(!cache.verify(&alg, sha256.as_slice()));
            assert!(verify_message_digest(&alg, message, md2.as_slice()));
            assert!(!verify_message_digest(&alg, message, &[0; 16]));
        }

        // Alias OIDs for MD2 share a single cached digest entry.
        assert_eq!(cache.digests.len(), 1);

        for oid in [rfc5912::ID_SHA_256, rfc5912::SHA_256_WITH_RSA_ENCRYPTION]
        {
            let alg = algorithm(&oid);
            assert!(cache.verify(&alg, sha256.as_slice()));
            assert!(!cache.verify(&alg, md2.as_slice()));
        }

        assert_eq!(cache.digests.len(), 2);

        // Unknown hashing algorithms never verify and don't hash anything.
        let alg = algorithm(&rfc5912::RSA_ENCRYPTION);
        assert!(!cache.verify(&alg, md2.as_slice()));
        assert!(!cache.verify(&alg, &[]));
        assert_eq!(cache.digests.len(), 2);
    }

    #[test]
    fn cert_verification_cache() {
        use crate::modules::utils::asn1::SignedData;

        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() < 0x80 {
                out.push(content.len() as u8);
            } else {
                let len = content.len().to_be_bytes();
                let len = &len[len.iter().position(|&b| b != 0).unwrap()..];
                out.push(0x80 | len.len() as u8);
                out.extend_from_slice(len);
            }
            out.extend_from_slice(content);
            out
        }

        fn cn(name: &[u8]) -> Vec<u8> {
            let oid_cn = tlv(0x06, &[0x55, 0x04, 0x03]);
            tlv(
                0x30,
                &tlv(0x31, &tlv(0x30, &[oid_cn, tlv(0x0c, name)].concat())),
            )
        }

        fn dummy_cert(serial: u8, subject: &[u8], issuer: &[u8]) -> Vec<u8> {
            let alg = tlv(
                0x30,
                &[
                    tlv(0x06, rfc5912::SHA_256_WITH_RSA_ENCRYPTION.as_bytes()),
                    vec![0x05, 0x00],
                ]
                .concat(),
            );
            let validity = tlv(
                0x30,
                &[tlv(0x17, b"200101000000Z"), tlv(0x17, b"300101000000Z")]
                    .concat(),
            );
            let spki = tlv(0x30, &[alg.clone(), tlv(0x03, &[0x00])].concat());
            let tbs = tlv(
                0x30,
                &[
                    tlv(0xa0, &tlv(0x02, &[0x02])),
                    tlv(0x02, &[serial]),
                    alg.clone(),
                    cn(issuer),
                    validity,
                    cn(subject),
                    spki,
                ]
                .concat(),
            );
            tlv(0x30, &[tbs, alg, tlv(0x03, &[0x00])].concat())
        }

        // Two-cert chain: leaf (serial 1, issued by "root") -> root (serial 2,
        // self-signed).
        let raw =
            [dummy_cert(1, b"leaf", b"root"), dummy_cert(2, b"root", b"root")]
                .concat();
        let (rem, certs) = SignedData::parse_certificates(&raw);
        assert!(rem.is_empty());
        assert_eq!(certs.len(), 2);

        let mut cache = CertVerificationCache::default();
        let leaf_chain = || CertificateChain::new(&certs, Some(&certs[0]));

        // First walk fails (dummy SPKI) and caches the (leaf, root) link.
        assert!(!leaf_chain().verify(&mut cache));
        assert_eq!(cache.len(), 1);
        let key = (certs[0].x509.as_raw(), certs[1].x509.as_raw());
        assert_eq!(cache.get(&key), Some(&false));

        // Flipping the cached entry proves subsequent walks read from cache
        // instead of re-verifying the link.
        cache.insert(key, true);
        assert!(leaf_chain().verify(&mut cache));
        assert_eq!(cache.len(), 1);

        // `find_signing_cert` prefers an exact (issuer, serial) match over an
        // earlier certificate that shares only the serial or only the issuer,
        // and falls back to the first matching serial if no issuer matches.
        let pool_raw = [
            dummy_cert(1, b"attacker", b"attacker_ca"),
            dummy_cert(2, b"decoy_same_issuer", b"real_ca"),
            dummy_cert(1, b"victim", b"real_ca"),
        ]
        .concat();
        let (rem, pool) = SignedData::parse_certificates(&pool_raw);
        assert!(rem.is_empty());
        assert_eq!(pool.len(), 3);

        let real_ca = &pool[2].x509.tbs_certificate.issuer;
        let attacker_ca = &pool[0].x509.tbs_certificate.issuer;

        // Exact (issuer, serial) picks `victim` even though `attacker` has the
        // same serial earlier and `decoy_same_issuer` has the same issuer earlier.
        let found = find_signing_cert(&pool, real_ca, &BigUint::from(1u8));
        assert_eq!(found.unwrap().x509.as_raw(), pool[2].x509.as_raw());

        // Different serial with same issuer picks `decoy_same_issuer`.
        let found = find_signing_cert(&pool, real_ca, &BigUint::from(2u8));
        assert_eq!(found.unwrap().x509.as_raw(), pool[1].x509.as_raw());

        // No exact (issuer, serial) match falls back to first cert with serial.
        let found = find_signing_cert(&pool, attacker_ca, &BigUint::from(2u8));
        assert_eq!(found.unwrap().x509.as_raw(), pool[1].x509.as_raw());

        // Unknown serial returns None even if issuer exists.
        assert!(
            find_signing_cert(&pool, real_ca, &BigUint::from(99u8)).is_none()
        );
    }
}
