//! TCP-layer DoIP client: handshake (routing activation), diagnostic messages.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::debug;

use crate::header::{
    encode_diagnostic_message, encode_frame, write_routing_activation_request, DoipHeader,
    PayloadType, HEADER_SIZE,
};
use crate::{DoipError, Result};

/// Default routing-activation response code that indicates success.
pub const RA_OK: u8 = 0x10;

/// Asynchronous DoIP client.
#[derive(Debug)]
pub struct DoipClient {
    stream: TcpStream,
    /// Tester source address negotiated at activation time.
    pub source_address: u16,
    /// Default target (gateway) address, taken from the activation response.
    pub gateway_address: u16,
    /// Per-call I/O deadline.
    pub default_timeout: Duration,
}

impl DoipClient {
    /// Connect to a DoIP entity, perform routing activation, and return a
    /// ready-to-use client.
    pub async fn connect(
        addr: SocketAddr,
        tester_source_address: u16,
        activation_type: u8,
    ) -> Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        let mut client = Self {
            stream,
            source_address: tester_source_address,
            gateway_address: 0,
            default_timeout: Duration::from_secs(5),
        };
        client.do_routing_activation(activation_type).await?;
        Ok(client)
    }

    /// Send the routing activation request and parse the response.
    async fn do_routing_activation(&mut self, activation_type: u8) -> Result<()> {
        let mut payload = Vec::with_capacity(11);
        write_routing_activation_request(&mut payload, self.source_address, activation_type, 0);
        let header = DoipHeader::v2019(PayloadType::RoutingActivationRequest, payload.len() as u32);
        let frame = encode_frame(&header, &payload);
        self.write_all_with_timeout(&frame).await?;

        let (resp_header, resp_payload) = self.read_frame().await?;
        if resp_header.payload_type != PayloadType::RoutingActivationResponse {
            return Err(DoipError::Protocol("unexpected response payload type"));
        }
        if resp_payload.len() < 9 {
            return Err(DoipError::Protocol("activation response too short"));
        }
        // Layout: tester_addr(2) + entity_addr(2) + response_code(1) + reserved(4) [+ oem(4)]
        let entity_addr = u16::from_be_bytes([resp_payload[2], resp_payload[3]]);
        let response_code = resp_payload[4];
        if response_code != RA_OK {
            return Err(DoipError::RoutingActivationRefused(response_code));
        }
        self.gateway_address = entity_addr;
        debug!(
            entity_addr = format!("{:04X}", entity_addr),
            "routing activated"
        );
        Ok(())
    }

    /// Send a UDS request to `target_address` and return the application-layer response.
    ///
    /// The response is the bytes immediately after the (source_address,
    /// target_address) 4-byte prefix in the DoIP diagnostic message payload.
    pub async fn uds_request(&mut self, target_address: u16, uds: &[u8]) -> Result<Vec<u8>> {
        let payload = encode_diagnostic_message(self.source_address, target_address, uds);
        let header = DoipHeader::v2019(PayloadType::DiagnosticMessage, payload.len() as u32);
        let frame = encode_frame(&header, &payload);
        self.write_all_with_timeout(&frame).await?;

        // We expect a DiagnosticAck (0x8002) and then a DiagnosticMessage
        // (0x8001) carrying the response. Some ECUs reorder these or skip the
        // ack — handle both cases.
        loop {
            let (h, p) = self.read_frame().await?;
            match h.payload_type {
                PayloadType::DiagnosticAck => continue,
                PayloadType::DiagnosticNack => {
                    return Err(DoipError::Protocol("diagnostic NACK"));
                }
                PayloadType::DiagnosticMessage => {
                    if p.len() < 4 {
                        return Err(DoipError::Protocol("diagnostic message too short"));
                    }
                    return Ok(p[4..].to_vec());
                }
                _ => return Err(DoipError::Protocol("unexpected DoIP frame")),
            }
        }
    }

    /// Read exactly one DoIP frame (header + payload bytes).
    async fn read_frame(&mut self) -> Result<(DoipHeader, Vec<u8>)> {
        let mut hdr = [0u8; HEADER_SIZE];
        self.read_exact_with_timeout(&mut hdr).await?;
        let header = DoipHeader::decode(&hdr)?;
        let mut payload = vec![0u8; header.payload_length as usize];
        if !payload.is_empty() {
            self.read_exact_with_timeout(&mut payload).await?;
        }
        Ok((header, payload))
    }

    async fn write_all_with_timeout(&mut self, buf: &[u8]) -> Result<()> {
        timeout(self.default_timeout, self.stream.write_all(buf))
            .await
            .map_err(|_| DoipError::Timeout)??;
        Ok(())
    }

    async fn read_exact_with_timeout(&mut self, buf: &mut [u8]) -> Result<()> {
        timeout(self.default_timeout, self.stream.read_exact(buf))
            .await
            .map_err(|_| DoipError::Timeout)??;
        Ok(())
    }
}
