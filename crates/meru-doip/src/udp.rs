//! UDP-layer DoIP: vehicle identification request + vehicle announcement.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::debug;

use crate::header::{encode_frame, DoipHeader, PayloadType, HEADER_SIZE, PORT_DOIP};
use crate::{DoipError, Result};

/// IPv4 limited broadcast address.
pub const LIMITED_BROADCAST: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 255);

/// A vehicle-identification-request *frame* (header + empty payload).
#[derive(Debug, Clone, Copy)]
pub struct VehicleIdRequest;

impl VehicleIdRequest {
    /// Wire bytes.
    #[must_use]
    pub fn encode() -> Vec<u8> {
        let h = DoipHeader::v2019(PayloadType::VehicleIdRequest, 0);
        encode_frame(&h, &[])
    }
}

/// A decoded vehicle announcement / identification response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VehicleAnnouncement {
    /// VIN (17 ASCII bytes, padded with `\x00` if unknown).
    pub vin: [u8; 17],
    /// Logical address of the DoIP entity (gateway).
    pub logical_address: u16,
    /// EID (MAC-like 6-byte identifier).
    pub eid: [u8; 6],
    /// GID (6-byte group identifier).
    pub gid: [u8; 6],
    /// Further-action byte (0x00 = no action required).
    pub further_action: u8,
    /// VIN/GID sync status (optional, ISO 13400-2:2019 added this field).
    pub vin_gid_sync_status: Option<u8>,
}

impl VehicleAnnouncement {
    /// Decode an announcement payload (32 or 33 bytes).
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() < 32 {
            return Err(DoipError::Protocol("vehicle announcement too short"));
        }
        let mut vin = [0u8; 17];
        vin.copy_from_slice(&payload[..17]);
        let logical_address = u16::from_be_bytes([payload[17], payload[18]]);
        let mut eid = [0u8; 6];
        eid.copy_from_slice(&payload[19..25]);
        let mut gid = [0u8; 6];
        gid.copy_from_slice(&payload[25..31]);
        let further_action = payload[31];
        let vin_gid_sync_status = payload.get(32).copied();
        Ok(Self {
            vin,
            logical_address,
            eid,
            gid,
            further_action,
            vin_gid_sync_status,
        })
    }
}

/// Broadcast a vehicle ID request and collect announcements until `deadline`.
pub async fn discover(deadline: Duration) -> Result<Vec<VehicleAnnouncement>> {
    let local = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    let sock = UdpSocket::bind(local).await?;
    sock.set_broadcast(true)?;
    let bcast = SocketAddrV4::new(LIMITED_BROADCAST, PORT_DOIP);
    let payload = VehicleIdRequest::encode();
    sock.send_to(&payload, bcast).await?;
    debug!("vehicle ID request broadcast sent");

    let mut announcements = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match timeout(deadline, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _peer))) => {
                if n < HEADER_SIZE {
                    continue;
                }
                let Ok(header) = DoipHeader::decode(&buf[..HEADER_SIZE]) else {
                    continue;
                };
                if header.payload_type != PayloadType::VehicleAnnouncement {
                    continue;
                }
                let payload =
                    &buf[HEADER_SIZE..n.min(HEADER_SIZE + header.payload_length as usize)];
                if let Ok(a) = VehicleAnnouncement::decode(payload) {
                    announcements.push(a);
                }
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => break,
        }
    }
    Ok(announcements)
}

/// Encode a `Vehicle identification request with VIN` payload.
#[must_use]
pub fn encode_vehicle_id_request_with_vin(vin: &[u8; 17]) -> Vec<u8> {
    vin.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vehicle_id_request_is_8_bytes() {
        let buf = VehicleIdRequest::encode();
        assert_eq!(buf.len(), HEADER_SIZE);
        assert_eq!(buf[0], 0x03);
        assert_eq!(buf[1], !0x03);
        assert_eq!(&buf[2..4], &[0x00, 0x01]); // payload type 0x0001
        assert_eq!(&buf[4..8], &[0x00, 0x00, 0x00, 0x00]); // length 0
    }

    #[test]
    fn vehicle_announcement_decode_32() {
        let mut p = vec![0u8; 32];
        // VIN bytes
        p[..17].copy_from_slice(b"WDB223AAAA1234567");
        // logical addr 0x1234
        p[17] = 0x12;
        p[18] = 0x34;
        p[19..25].copy_from_slice(&[1, 2, 3, 4, 5, 6]); // EID
        p[25..31].copy_from_slice(&[7, 8, 9, 10, 11, 12]); // GID
        p[31] = 0;
        let a = VehicleAnnouncement::decode(&p).unwrap();
        assert_eq!(a.logical_address, 0x1234);
        assert_eq!(&a.vin, b"WDB223AAAA1234567");
        assert_eq!(a.vin_gid_sync_status, None);
    }
}
