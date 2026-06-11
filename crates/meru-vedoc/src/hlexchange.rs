//! Parser for the VeDoc **VP-online high-level exchange** file (`.exf`).
//!
//! When a Xentry initial-startup / variant-programming (VP) session cannot
//! reach the Daimler online backend directly, it serialises the online
//! request into an *offboard* exchange file named like
//! `SW_<FIN>_Request.exf`. The operator carries that file to a connected
//! machine (or uploads it to VeDoc), and the backend answers with a matching
//! response `.exf` carrying the flashware / coding data.
//!
//! The container is a tiny XML envelope in the
//! `urn:daimler:vponline.hlexchange` namespace:
//!
//! ```xml
//! <ns3:hlexchange ...>
//!   <mapping>
//!     <name>hlt_0219</name>
//!     <sessionkey>BASE64…</sessionkey>
//!   </mapping>
//!   <payload>BASE64…</payload>
//! </ns3:hlexchange>
//! ```
//!
//! Both Base64 blobs are **encrypted**, not merely encoded:
//!
//! * `<sessionkey>` is an asymmetric *key-transport* block — for the observed
//!   files exactly 128 bytes (RSA-1024), i.e. the symmetric content key
//!   wrapped with the backend's public key.
//! * `<payload>` is the symmetric ciphertext of the (compressed) request
//!   document. Its length is a whole number of 16-byte blocks and its byte
//!   distribution is essentially flat, which is consistent with AES-CBC.
//!
//! This crate therefore *parses and characterises* the envelope; it cannot
//! decrypt the payload, because that requires the OEM (Daimler) private key,
//! which by design lives only on the backend. [`HlExchange::try_decrypt`]
//! makes that explicit rather than pretending otherwise (mirroring the
//! "no OEM secrets in-tree" stance of `meru-secaccess`).

use base64::Engine;
use serde::{Deserialize, Serialize};

/// Namespace that identifies a VP-online high-level exchange document.
pub const HLEXCHANGE_NS: &str = "urn:daimler:vponline.hlexchange";

/// A parsed VeDoc VP-online exchange (`.exf`) envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HlExchange {
    /// Mapping name from `<mapping><name>` (e.g. `hlt_0219`), identifying the
    /// high-level transaction template the backend should apply.
    pub mapping_name: String,
    /// The wrapped symmetric session key (`<sessionkey>`).
    pub session_key: EncryptedBlob,
    /// The encrypted request body (`<payload>`).
    pub payload: EncryptedBlob,
    /// Heuristic assessment of the cryptography in use.
    pub assessment: CryptoAssessment,
}

/// One Base64-wrapped, encrypted blob (`<sessionkey>` or `<payload>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncryptedBlob {
    /// Length of the Base64 text as it appears in the file.
    pub base64_len: usize,
    /// Length of the decoded ciphertext in bytes.
    pub byte_len: usize,
    /// Shannon entropy of the decoded bytes, in bits per byte (0..=8).
    pub entropy_bits_per_byte: f64,
    /// Hex preview of the first bytes, for eyeballing structure.
    pub head_hex: String,
    /// The decoded ciphertext bytes (not serialised — recovered on demand).
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

impl EncryptedBlob {
    fn from_base64(b64: &str) -> Result<Self, ExfError> {
        let cleaned: String = b64.split_whitespace().collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(cleaned.as_bytes())
            .map_err(ExfError::Base64)?;
        let head_len = bytes.len().min(16);
        Ok(Self {
            base64_len: b64.trim().len(),
            byte_len: bytes.len(),
            entropy_bits_per_byte: shannon_entropy(&bytes),
            head_hex: hex::encode(&bytes[..head_len]),
            bytes,
        })
    }
}

/// Heuristic classification of the wrapping / payload ciphers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CryptoAssessment {
    /// Bit length of the session-key blob (`byte_len * 8`).
    pub session_key_bits: usize,
    /// Inferred key-transport scheme (e.g. `RSA-1024`), or `unknown`.
    pub session_key_scheme: String,
    /// Whether the payload length is a whole number of cipher blocks.
    pub payload_block_aligned: bool,
    /// Block size the payload aligns to, in bytes (16 for AES).
    pub payload_block_size: usize,
    /// Inferred symmetric scheme for the payload.
    pub payload_scheme: String,
    /// Human-readable observations.
    pub notes: Vec<String>,
}

impl CryptoAssessment {
    fn derive(session_key: &EncryptedBlob, payload: &EncryptedBlob) -> Self {
        let session_key_bits = session_key.byte_len * 8;
        let session_key_scheme = match session_key.byte_len {
            128 => "RSA-1024 (asymmetric key transport)".to_string(),
            256 => "RSA-2048 (asymmetric key transport)".to_string(),
            384 => "RSA-3072 (asymmetric key transport)".to_string(),
            512 => "RSA-4096 (asymmetric key transport)".to_string(),
            n => format!("unknown ({n}-byte key-transport block)"),
        };

        let block_size = 16usize;
        let payload_block_aligned = payload.byte_len != 0 && payload.byte_len % block_size == 0;
        let payload_scheme = if payload_block_aligned {
            "AES (128/192/256) in a CBC-style block mode — block-aligned ciphertext".to_string()
        } else {
            "stream cipher or non-block-aligned ciphertext".to_string()
        };

        let mut notes = Vec::new();
        if payload.entropy_bits_per_byte > 7.5 {
            notes.push(
                "payload entropy is near-maximal (~8 bits/byte): the body is encrypted, \
                 not merely compressed or Base64-wrapped"
                    .to_string(),
            );
        }
        notes.push(
            "decryption requires the Daimler VeDoc backend private key, which is not \
             present in-tree and is not recoverable from the file"
                .to_string(),
        );

        Self {
            session_key_bits,
            session_key_scheme,
            payload_block_aligned,
            payload_block_size: block_size,
            payload_scheme,
            notes,
        }
    }
}

/// Errors that can occur while parsing an `.exf` envelope.
#[derive(Debug, thiserror::Error)]
pub enum ExfError {
    /// The XML was malformed or not UTF-8.
    #[error("malformed exchange XML: {0}")]
    Xml(String),
    /// A required element (`name`, `sessionkey`, `payload`) was missing.
    #[error("missing <{0}> element")]
    MissingElement(&'static str),
    /// A Base64 blob could not be decoded.
    #[error("base64 decode failed: {0}")]
    Base64(base64::DecodeError),
}

/// Why a `.exf` payload cannot be decrypted offline.
#[derive(Debug, thiserror::Error)]
pub enum DecryptError {
    /// The asymmetric private key needed to unwrap the session key is not
    /// available (it lives only on the OEM backend).
    #[error(
        "cannot decrypt: the VeDoc backend RSA private key is required to unwrap the \
         session key and is not available offline"
    )]
    PrivateKeyUnavailable,
}

impl HlExchange {
    /// Parse a `.exf` envelope from XML text.
    pub fn parse(xml: &str) -> Result<Self, ExfError> {
        let mapping_name = extract_element(xml, "name")?;
        let session_key_b64 = extract_element(xml, "sessionkey")?;
        let payload_b64 = extract_element(xml, "payload")?;

        let session_key = EncryptedBlob::from_base64(&session_key_b64)?;
        let payload = EncryptedBlob::from_base64(&payload_b64)?;
        let assessment = CryptoAssessment::derive(&session_key, &payload);

        Ok(Self {
            mapping_name,
            session_key,
            payload,
            assessment,
        })
    }

    /// Parse a `.exf` envelope from raw file bytes (expects UTF-8).
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, ExfError> {
        let text = std::str::from_utf8(bytes).map_err(|e| ExfError::Xml(e.to_string()))?;
        Self::parse(text)
    }

    /// Attempt to decrypt the payload.
    ///
    /// This always fails with [`DecryptError::PrivateKeyUnavailable`]: the
    /// session key is wrapped with the backend's RSA public key, so unwrapping
    /// it (and hence decrypting the payload) needs the corresponding private
    /// key, which is held only by the OEM backend. The method exists to make
    /// that limitation explicit and testable.
    pub fn try_decrypt(&self) -> Result<Vec<u8>, DecryptError> {
        Err(DecryptError::PrivateKeyUnavailable)
    }
}

/// Extract the inner text of the first `<tag>…</tag>` element.
///
/// The exchange files use namespace prefixes only on the root element, so a
/// plain (non-namespaced) tag match is sufficient for the children we need and
/// avoids depending on namespace-aware traversal.
fn extract_element(xml: &str, tag: &str) -> Result<String, ExfError> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml
        .find(&open)
        .ok_or(ExfError::MissingElement(leak_tag(tag)))?
        + open.len();
    let end = xml[start..]
        .find(&close)
        .ok_or(ExfError::MissingElement(leak_tag(tag)))?
        + start;
    Ok(xml[start..end].trim().to_string())
}

/// Map the handful of expected tag names to `'static` strings for the error
/// type, without leaking arbitrary input.
fn leak_tag(tag: &str) -> &'static str {
    match tag {
        "name" => "name",
        "sessionkey" => "sessionkey",
        "payload" => "payload",
        _ => "element",
    }
}

/// Shannon entropy of a byte slice, in bits per byte.
#[allow(clippy::cast_precision_loss)] // counts are tiny relative to f64 mantissa
fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    // Round to 3 decimals to keep JSON output stable across platforms.
    (h * 1000.0).round() / 1000.0
}
