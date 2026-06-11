//! Per-(channel, ecu) UDS session state machine.

use std::collections::HashMap;

use serde::Serialize;

use crate::uds::{decode, UdsDecoded};
use crate::wire::{FrameDirection, TraceFrame};

/// Identifies a logical conversation. The address comes from the lower 16
/// bits of the J2534 protocol-level ID (CAN-id / DoIP logical address) if it
/// can be guessed, else 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct SessionId {
    /// J2534 channel id (or 0 for DoIP MitM).
    pub channel: u32,
    /// ECU response address as best-effort heuristic.
    pub ecu_addr: u32,
}

/// Per-ECU running state inferred from the dialog.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SessionState {
    /// Most-recent diagnostic session (default 0x01 if never set).
    pub diag_session: u8,
    /// Security level currently unlocked (0 = locked).
    pub security_level: u8,
    /// Last seed bytes the ECU emitted (after a 0x27 odd subfunction).
    pub last_seed: Vec<u8>,
    /// Last key bytes the tester sent (after a 0x27 even subfunction).
    pub last_key: Vec<u8>,
    /// Number of DTCs read.
    pub dtc_reads: u32,
    /// Number of ReadDataByIdentifier requests.
    pub did_reads: u32,
    /// Number of WriteDataByIdentifier requests (coding writes).
    pub coding_writes: u32,
    /// Number of routine control requests.
    pub routine_calls: u32,
    /// Number of flash blocks transferred (TransferData).
    pub flash_blocks: u32,
}

/// One human-meaningful event extracted from the live trace.
#[derive(Debug, Clone, Serialize)]
pub struct SessionEvent {
    /// Session this event belongs to.
    pub session: SessionId,
    /// Microseconds since UNIX epoch.
    pub timestamp_us: u64,
    /// Direction.
    pub direction: FrameDirection,
    /// Decoded UDS PDU.
    pub uds: UdsDecoded,
    /// Optional semantic tag inferred by the tracker (e.g. `"security:seed"`).
    pub tag: Option<&'static str>,
}

/// Tracks all sessions seen by the analyzer.
#[derive(Debug, Default)]
pub struct SessionTracker {
    sessions: HashMap<SessionId, SessionState>,
}

impl SessionTracker {
    /// Construct an empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume one frame and emit zero-or-one `SessionEvent` if the PDU
    /// decodes as a UDS service. Updates session state in-place.
    ///
    /// Host-event frames (file/registry/library/process events) are not
    /// UDS-bearing and are explicitly skipped here — they are rendered by
    /// the [`crate::report::MarkdownSink`] directly instead.
    pub fn observe(&mut self, frame: &TraceFrame) -> Option<SessionEvent> {
        if frame.kind.is_host_event() {
            return None;
        }
        let uds = decode(&frame.data)?;
        let id = SessionId {
            channel: frame.channel_id,
            ecu_addr: 0,
        };
        let st = self.sessions.entry(id).or_default();
        let tag = update_state(st, &uds, frame.direction, &frame.data);
        Some(SessionEvent {
            session: id,
            timestamp_us: frame.timestamp_us,
            direction: frame.direction,
            uds,
            tag,
        })
    }

    /// Read-only access to the per-session state map.
    #[must_use]
    pub fn sessions(&self) -> &HashMap<SessionId, SessionState> {
        &self.sessions
    }
}

fn update_state(
    st: &mut SessionState,
    uds: &UdsDecoded,
    dir: FrameDirection,
    raw: &[u8],
) -> Option<&'static str> {
    match (uds.sid, uds.is_response, uds.is_negative) {
        (0x10, true, false) => {
            if let Some(sub) = uds.subfunction {
                st.diag_session = sub;
            }
            Some("session:enter")
        }
        (0x27, false, false) => {
            if let Some(sub) = uds.subfunction {
                if sub & 0x01 == 1 {
                    Some("security:request_seed")
                } else {
                    // Even subfunction = sending key.
                    st.last_key = raw.iter().skip(2).copied().collect();
                    Some("security:send_key")
                }
            } else {
                None
            }
        }
        (0x27, true, false) => {
            if let Some(sub) = uds.subfunction {
                if sub & 0x01 == 1 {
                    st.last_seed = raw.iter().skip(2).copied().collect();
                    Some("security:seed")
                } else {
                    st.security_level = sub.saturating_sub(1);
                    Some("security:unlocked")
                }
            } else {
                None
            }
        }
        (0x22, false, false) => {
            if matches!(dir, FrameDirection::ClientToEcu) {
                st.did_reads += 1;
            }
            None
        }
        (0x2E, false, false) => {
            if matches!(dir, FrameDirection::ClientToEcu) {
                st.coding_writes += 1;
            }
            Some("coding:write")
        }
        (0x31, false, false) => {
            if matches!(dir, FrameDirection::ClientToEcu) {
                st.routine_calls += 1;
            }
            Some("routine:invoke")
        }
        (0x19, false, false) => {
            if matches!(dir, FrameDirection::ClientToEcu) {
                st.dtc_reads += 1;
            }
            Some("dtc:read")
        }
        (0x34, false, false) => Some("flash:request_download"),
        (0x36, false, false) => {
            if matches!(dir, FrameDirection::ClientToEcu) {
                st.flash_blocks += 1;
            }
            Some("flash:transfer")
        }
        (0x37, false, false) => Some("flash:exit"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{FrameDirection, FrameKind, TraceFrame};

    fn frame(dir: FrameDirection, data: Vec<u8>) -> TraceFrame {
        TraceFrame {
            kind: FrameKind::WriteMsg,
            direction: dir,
            timestamp_us: 0,
            device_id: 0,
            channel_id: 1,
            protocol_id: 6,
            rx_status: 0,
            tx_flags: 0,
            data,
        }
    }

    #[test]
    fn tracks_seed_then_key_then_unlocked() {
        let mut t = SessionTracker::new();
        // Request seed
        let ev = t
            .observe(&frame(FrameDirection::ClientToEcu, vec![0x27, 0x01]))
            .unwrap();
        assert_eq!(ev.tag, Some("security:request_seed"));
        // ECU returns seed
        let ev = t
            .observe(&frame(
                FrameDirection::EcuToClient,
                vec![0x67, 0x01, 0xDE, 0xAD, 0xBE, 0xEF],
            ))
            .unwrap();
        assert_eq!(ev.tag, Some("security:seed"));
        // Tester sends key
        let _ = t.observe(&frame(
            FrameDirection::ClientToEcu,
            vec![0x27, 0x02, 1, 2, 3, 4],
        ));
        // ECU confirms unlock
        let _ = t.observe(&frame(FrameDirection::EcuToClient, vec![0x67, 0x02]));
        let st = t
            .sessions()
            .get(&SessionId {
                channel: 1,
                ecu_addr: 0,
            })
            .unwrap();
        assert_eq!(st.last_seed, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(st.last_key, vec![1, 2, 3, 4]);
        // security_level = sub.saturating_sub(1) = 0x02 - 1 = 1
        assert_eq!(st.security_level, 1);
    }

    #[test]
    fn counts_routine_and_coding_writes() {
        let mut t = SessionTracker::new();
        t.observe(&frame(
            FrameDirection::ClientToEcu,
            vec![0x31, 0x01, 0x02, 0x03],
        ));
        t.observe(&frame(
            FrameDirection::ClientToEcu,
            vec![0x2E, 0xF1, 0x87, 0xAA],
        ));
        t.observe(&frame(
            FrameDirection::ClientToEcu,
            vec![0x2E, 0xF1, 0x88, 0xBB],
        ));
        let st = t
            .sessions()
            .get(&SessionId {
                channel: 1,
                ecu_addr: 0,
            })
            .unwrap();
        assert_eq!(st.routine_calls, 1);
        assert_eq!(st.coding_writes, 2);
    }
}
