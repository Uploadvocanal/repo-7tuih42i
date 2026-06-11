//! Tokio-based ingest: read trace frames from any byte source, decode them,
//! drive the [`SessionTracker`] and forward to a [`ReportSink`].
//!
//! The transport-specific listeners (Windows named pipe / Unix domain socket)
//! provide an `AsyncRead` and call [`run_ingest`] on it. Listeners live in
//! separate (small) modules to keep this one transport-agnostic.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::report::ReportSink;
use crate::session::SessionTracker;
use crate::wire::{decode_frame, FRAME_PREFIX_SIZE};
use crate::Result;

/// Optional raw-capture sink: the exact bytes read off the transport are
/// mirrored here verbatim, producing a file that [`replay`] can re-ingest
/// (e.g. after the decoders improve). Boxed so callers that don't capture can
/// pass `None` without naming a writer type.
pub type RawCapture = Box<dyn AsyncWrite + Unpin + Send>;

/// Read frames forever from `reader`, decode and forward to `sink`. Returns
/// when the reader hits EOF.
///
/// When `capture` is `Some`, the raw bytes read off `reader` are mirrored to
/// it verbatim before decoding, yielding a file that [`replay`] can re-ingest.
pub async fn run_ingest<R, S>(
    mut reader: R,
    sink: Arc<S>,
    mut capture: Option<RawCapture>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    S: ReportSink + ?Sized + 'static,
{
    let tracker = Arc::new(Mutex::new(SessionTracker::new()));
    let mut accum: Vec<u8> = Vec::with_capacity(8192);
    let mut buf = [0u8; 8192];

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            if let Some(c) = capture.as_mut() {
                c.flush().await?;
            }
            return Ok(());
        }
        if let Some(c) = capture.as_mut() {
            c.write_all(&buf[..n]).await?;
        }
        accum.extend_from_slice(&buf[..n]);

        loop {
            if accum.len() < FRAME_PREFIX_SIZE {
                break;
            }
            // Peek data_len from offset 32+4.
            let data_len =
                u32::from_le_bytes([accum[32 + 4], accum[32 + 5], accum[32 + 6], accum[32 + 7]])
                    as usize;
            let total = FRAME_PREFIX_SIZE + data_len;
            if accum.len() < total {
                break;
            }
            let frame = match decode_frame(&accum[..total]) {
                Ok(f) => f,
                Err(e) => {
                    accum.drain(..FRAME_PREFIX_SIZE);
                    return Err(e);
                }
            };
            accum.drain(..total);

            let event = {
                let mut t = tracker.lock().await;
                t.observe(&frame)
            };
            sink.record(&frame, event.as_ref()).await?;
        }
    }
}

/// Convenience function: parse the entire byte buffer as a sequence of frames
/// and drive a sink. Useful for replaying captured traces.
pub async fn replay<S: ReportSink + ?Sized + 'static>(bytes: &[u8], sink: Arc<S>) -> Result<()> {
    // tokio's `io::Cursor`-equivalent: a `Vec<u8>` wrapped in
    // `std::io::Cursor` already implements `AsyncRead` when wrapped via
    // tokio's `BufReader::new`. The simplest way without pulling in
    // `tokio-util` is to feed bytes into a Tokio duplex.
    let (mut tx, rx) = tokio::io::duplex(bytes.len().max(1));
    let bytes = bytes.to_vec();
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let _ = tx.write_all(&bytes).await;
        let _ = tx.shutdown().await;
    });
    run_ingest(rx, sink, None).await
}

/// Replay a file that may be either a `.cmcap` capture bundle (magic-prefixed,
/// self-describing header + raw frames) or a legacy plain-raw frame stream.
///
/// For a bundle, the manifest is emitted to the sink first (via
/// [`ReportSink::record_manifest`]) and only the trailing frame region is
/// decoded; otherwise the whole buffer is replayed verbatim.
pub async fn replay_auto<S: ReportSink + ?Sized + 'static>(
    bytes: &[u8],
    sink: Arc<S>,
) -> Result<()> {
    if let Some((manifest, frames)) = crate::bundle::split_bundle(bytes) {
        sink.record_manifest(&manifest).await?;
        replay(frames, sink).await
    } else {
        replay(bytes, sink).await
    }
}

/// Re-export so consumers don't need to depend on anyhow directly.
pub use crate::Result as IngestResult;
