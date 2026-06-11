//! Single-file capture bundle (`.cmcap`).
//!
//! A capture bundle is the *one* self-contained file an operator hands off for
//! offline analysis. It is the raw wire stream (exactly the bytes the shim /
//! `meru-etw` sent — byte-for-byte replayable) prefixed with a small
//! self-describing header so the analyst knows the tool version and capture
//! context without any out-of-band metadata.
//!
//! Layout:
//!
//! ```text
//!   offset  size  field
//!   0       6     magic  = "CMCAP\0"
//!   6       1     version (= CMCAP_VERSION)
//!   7       4     manifest_len (u32 LE)
//!   11      N     manifest  (UTF-8 JSON, `CaptureManifest`)
//!   11+N    ...   raw wire frames (see `wire`), concatenated verbatim
//! ```
//!
//! The frame region is identical to a plain `--raw` capture, so
//! [`split_bundle`] simply peels off the header and hands the remainder to the
//! existing replay path. A file that does *not* start with the magic is a
//! legacy plain-raw capture and is replayed as-is.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Bundle magic. The trailing NUL keeps it from colliding with a wire frame,
/// whose first four bytes are the frame [`MAGIC`](crate::wire::MAGIC).
pub const CMCAP_MAGIC: &[u8; 6] = b"CMCAP\0";

/// Current bundle-format version.
pub const CMCAP_VERSION: u8 = 1;

/// Fixed-size portion of the header preceding the manifest JSON.
const HEADER_FIXED: usize = CMCAP_MAGIC.len() + 1 + 4;

/// Self-describing metadata carried at the head of a `.cmcap` file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureManifest {
    /// Producing tool (always `"meru's project"`).
    pub tool: String,
    /// Bundle-format version (mirrors [`CMCAP_VERSION`]).
    pub capture_version: u8,
    /// Wall-clock capture start, milliseconds since the Unix epoch.
    pub created_unix_ms: u64,
    /// Human description of where the frames came from, e.g.
    /// `"tcp 127.0.0.1:13401"` or `"named-pipe \\.\pipe\meru"`.
    pub source: String,
    /// Optional free-form operator note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl CaptureManifest {
    /// Build a manifest stamped with the current time for the given `source`.
    #[must_use]
    pub fn now(source: impl Into<String>, note: Option<String>) -> Self {
        let created_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self {
            tool: "meru's project".to_owned(),
            capture_version: CMCAP_VERSION,
            created_unix_ms,
            source: source.into(),
            note,
        }
    }
}

/// Serialize a bundle header (magic + version + length-prefixed manifest JSON).
/// The raw frame stream is appended after this by the capture writer.
#[must_use]
pub fn encode_header(manifest: &CaptureManifest) -> Vec<u8> {
    let json = serde_json::to_vec(manifest).unwrap_or_default();
    let len = u32::try_from(json.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(HEADER_FIXED + json.len());
    out.extend_from_slice(CMCAP_MAGIC);
    out.push(CMCAP_VERSION);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&json);
    out
}

/// True if `bytes` begins with the bundle magic.
#[must_use]
pub fn is_bundle(bytes: &[u8]) -> bool {
    bytes.len() >= CMCAP_MAGIC.len() && &bytes[..CMCAP_MAGIC.len()] == CMCAP_MAGIC
}

/// If `bytes` is a `.cmcap` bundle, split it into its manifest and the trailing
/// raw frame stream. Returns `None` for a legacy plain-raw capture (no magic).
///
/// A truncated/garbled header that still starts with the magic yields `None`
/// for the manifest but the caller can fall back to treating the whole file as
/// frames; to keep that decision in one place we return `None` overall and let
/// the caller replay the original bytes verbatim.
#[must_use]
pub fn split_bundle(bytes: &[u8]) -> Option<(CaptureManifest, &[u8])> {
    if !is_bundle(bytes) || bytes.len() < HEADER_FIXED {
        return None;
    }
    let mlen = u32::from_le_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]) as usize;
    let start = HEADER_FIXED;
    let end = start.checked_add(mlen)?;
    if bytes.len() < end {
        return None;
    }
    let manifest: CaptureManifest = serde_json::from_slice(&bytes[start..end]).ok()?;
    Some((manifest, &bytes[end..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trips_with_frame_tail() {
        let manifest = CaptureManifest::now("tcp 127.0.0.1:13401", Some("xentry run".into()));
        let mut file = encode_header(&manifest);
        // Pretend the raw tee appended two "frames" worth of bytes.
        let frames = [0xAAu8; 73];
        file.extend_from_slice(&frames);

        let (got, tail) = split_bundle(&file).expect("is a bundle");
        assert_eq!(got.tool, "meru's project");
        assert_eq!(got.capture_version, CMCAP_VERSION);
        assert_eq!(got.source, "tcp 127.0.0.1:13401");
        assert_eq!(got.note.as_deref(), Some("xentry run"));
        assert_eq!(tail, &frames[..]);
    }

    #[test]
    fn plain_raw_stream_is_not_a_bundle() {
        // A legacy raw capture starts with the wire MAGIC, not CMCAP.
        let raw = crate::wire::MAGIC.to_le_bytes().to_vec();
        assert!(!is_bundle(&raw));
        assert!(split_bundle(&raw).is_none());
    }

    #[test]
    fn truncated_manifest_declines_gracefully() {
        let manifest = CaptureManifest::now("tcp", None);
        let mut file = encode_header(&manifest);
        file.truncate(file.len() - 3); // chop the JSON tail
        assert!(split_bundle(&file).is_none());
    }
}
