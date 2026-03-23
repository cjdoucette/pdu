/*
   Copyright (c) 2019 Alex Forster <alex@alexforster.com>

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.

   SPDX-License-Identifier: Apache-2.0
*/

use core::convert::TryInto;

use crate::{util, EspPdu, Error, Result};

/// Represents a UDP header and payload
#[derive(Debug, Copy, Clone)]
pub struct UdpPdu<'a> {
    buffer: &'a [u8],
}

/// NAT-T (NAT Traversal) port used for ESP-over-UDP encapsulation
pub const NAT_T_PORT: u16 = 4500;

/// Contains the inner payload of a [`UdpPdu`]
#[derive(Debug, Copy, Clone)]
pub enum Udp<'a> {
    Esp(EspPdu<'a>),
    Raw(&'a [u8]),
}

impl<'a> UdpPdu<'a> {
    /// Constructs a [`UdpPdu`] backed by the provided `buffer`
    pub fn new(buffer: &'a [u8]) -> Result<Self> {
        let pdu = UdpPdu { buffer };
        if buffer.len() < 8 {
            return Err(Error::Truncated);
        }
        Ok(pdu)
    }

    /// Returns a reference to the entire underlying buffer that was provided during construction
    pub fn buffer(&'a self) -> &'a [u8] {
        self.buffer
    }

    /// Consumes this object and returns a reference to the entire underlying buffer that was provided during
    /// construction
    pub fn into_buffer(self) -> &'a [u8] {
        self.buffer
    }

    /// Returns the slice of the underlying buffer that contains the header part of this PDU
    pub fn as_bytes(&'a self) -> &'a [u8] {
        self.clone().into_bytes()
    }

    /// Consumes this object and returns the slice of the underlying buffer that contains the header part of this PDU
    pub fn into_bytes(self) -> &'a [u8] {
        &self.buffer[0..8]
    }

    /// Returns an object representing the inner payload of this PDU
    pub fn inner(&'a self) -> Result<Udp<'a>> {
        self.clone().into_inner()
    }

    /// Consumes this object and returns an object representing the inner payload of this PDU
    ///
    /// If the source or destination port is 4500 (NAT-T), this will attempt to parse
    /// the payload as ESP. The first 4 bytes are checked for the non-ESP marker (all zeros
    /// per RFC 3948 Section 2.2); if present, the payload is returned as raw data,
    /// otherwise it's parsed as ESP.
    pub fn into_inner(self) -> Result<Udp<'a>> {
        let rest = &self.buffer[8..];
        // Check for NAT-T encapsulated ESP (RFC 3948 Section 2.2)
        // NAT-T uses port 4500, and the UDP payload starts with either:
        // - Non-ESP marker: 4 zero bytes (for IKE keepalives), return as raw
        // - ESP header: SPI (non-zero) followed by sequence number
        if (self.source_port() == NAT_T_PORT || self.destination_port() == NAT_T_PORT)
            && rest.len() >= 8
            && rest[0..4] != [0, 0, 0, 0]
        {
            return Ok(Udp::Esp(EspPdu::new(rest)?));
        }
        Ok(Udp::Raw(rest))
    }

    pub fn source_port(&'a self) -> u16 {
        u16::from_be_bytes(self.buffer[0..=1].try_into().unwrap())
    }

    pub fn destination_port(&'a self) -> u16 {
        u16::from_be_bytes(self.buffer[2..=3].try_into().unwrap())
    }

    pub fn length(&'a self) -> u16 {
        u16::from_be_bytes(self.buffer[4..=5].try_into().unwrap())
    }

    pub fn checksum(&'a self) -> u16 {
        u16::from_be_bytes(self.buffer[6..=7].try_into().unwrap())
    }

    pub fn computed_checksum(&'a self, ip: &crate::Ip) -> u16 {
        let mut csum = match ip {
            crate::Ip::Ipv4(ipv4) => util::checksum(&[
                &ipv4.source_address().as_ref(),
                &ipv4.destination_address().as_ref(),
                &[0x00, ipv4.protocol()].as_ref(),
                &self.length().to_be_bytes().as_ref(),
                &self.buffer[0..=5],
                &self.buffer[8..],
            ]),
            crate::Ip::Ipv6(ipv6) => util::checksum(&[
                &ipv6.source_address().as_ref(),
                &ipv6.destination_address().as_ref(),
                &(self.length() as u32).to_be_bytes().as_ref(),
                &[0x0, 0x0, 0x0, ipv6.computed_protocol()].as_ref(),
                &self.buffer[0..=5],
                &self.buffer[8..],
            ]),
        };

        if csum == 0 {
            csum = 0xFFFF;
        }

        csum
    }

    pub fn computed_data_offset(&'a self) -> usize {
        8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_udp_esp_nat_t_dest_port() {
        // UDP header with dest port 4500 (NAT-T), followed by ESP
        // UDP: src=12345, dst=4500, len=24, checksum=0
        // ESP: SPI=0x12345678, SeqNum=0x00000001
        let buffer: [u8; 24] = [
            0x30, 0x39, // Source port: 12345
            0x11, 0x94, // Destination port: 4500
            0x00, 0x18, // Length: 24
            0x00, 0x00, // Checksum: 0
            // ESP header
            0x12, 0x34, 0x56, 0x78, // SPI
            0x00, 0x00, 0x00, 0x01, // Sequence Number
            // ESP payload
            0xde, 0xad, 0xbe, 0xef,
            0xca, 0xfe, 0xba, 0xbe,
        ];

        let udp = UdpPdu::new(&buffer).unwrap();
        assert_eq!(udp.source_port(), 12345);
        assert_eq!(udp.destination_port(), 4500);

        match udp.into_inner().unwrap() {
            Udp::Esp(esp) => {
                assert_eq!(esp.spi(), 0x12345678);
                assert_eq!(esp.sequence_number(), 1);
            }
            Udp::Raw(_) => panic!("Expected ESP, got Raw"),
        }
    }

    #[test]
    fn test_udp_esp_nat_t_src_port() {
        // UDP header with src port 4500 (NAT-T), followed by ESP
        let buffer: [u8; 24] = [
            0x11, 0x94, // Source port: 4500
            0x30, 0x39, // Destination port: 12345
            0x00, 0x18, // Length: 24
            0x00, 0x00, // Checksum: 0
            // ESP header
            0xaa, 0xbb, 0xcc, 0xdd, // SPI
            0x00, 0x00, 0x00, 0x02, // Sequence Number
            // ESP payload
            0x11, 0x22, 0x33, 0x44,
            0x55, 0x66, 0x77, 0x88,
        ];

        let udp = UdpPdu::new(&buffer).unwrap();
        assert_eq!(udp.source_port(), 4500);

        match udp.into_inner().unwrap() {
            Udp::Esp(esp) => {
                assert_eq!(esp.spi(), 0xaabbccdd);
                assert_eq!(esp.sequence_number(), 2);
            }
            Udp::Raw(_) => panic!("Expected ESP, got Raw"),
        }
    }

    #[test]
    fn test_udp_non_esp_marker() {
        // UDP on port 4500 with non-ESP marker (IKE keepalive)
        // First 4 bytes of payload are zeros
        let buffer: [u8; 16] = [
            0x11, 0x94, // Source port: 4500
            0x11, 0x94, // Destination port: 4500
            0x00, 0x10, // Length: 16
            0x00, 0x00, // Checksum: 0
            // Non-ESP marker (4 zero bytes)
            0x00, 0x00, 0x00, 0x00,
            // IKE data
            0x11, 0x22, 0x33, 0x44,
        ];

        let udp = UdpPdu::new(&buffer).unwrap();

        match udp.into_inner().unwrap() {
            Udp::Raw(data) => {
                assert_eq!(data, &[0x00, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44]);
            }
            Udp::Esp(_) => panic!("Expected Raw (non-ESP marker), got ESP"),
        }
    }

    #[test]
    fn test_udp_regular_non_nat_t() {
        // Regular UDP on non-NAT-T port
        let buffer: [u8; 16] = [
            0x00, 0x50, // Source port: 80
            0x01, 0xbb, // Destination port: 443
            0x00, 0x10, // Length: 16
            0x00, 0x00, // Checksum: 0
            // Payload (could look like ESP but shouldn't be parsed as such)
            0x12, 0x34, 0x56, 0x78,
            0x00, 0x00, 0x00, 0x01,
        ];

        let udp = UdpPdu::new(&buffer).unwrap();

        match udp.into_inner().unwrap() {
            Udp::Raw(data) => {
                assert_eq!(data, &[0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x01]);
            }
            Udp::Esp(_) => panic!("Expected Raw, got ESP (shouldn't parse non-4500 as ESP)"),
        }
    }

    #[test]
    fn test_udp_nat_t_short_payload() {
        // UDP on port 4500 but payload too short for ESP (< 8 bytes)
        let buffer: [u8; 12] = [
            0x11, 0x94, // Source port: 4500
            0x30, 0x39, // Destination port: 12345
            0x00, 0x0c, // Length: 12
            0x00, 0x00, // Checksum: 0
            // Short payload (only 4 bytes, not enough for ESP)
            0x12, 0x34, 0x56, 0x78,
        ];

        let udp = UdpPdu::new(&buffer).unwrap();

        match udp.into_inner().unwrap() {
            Udp::Raw(data) => {
                assert_eq!(data, &[0x12, 0x34, 0x56, 0x78]);
            }
            Udp::Esp(_) => panic!("Expected Raw (payload too short), got ESP"),
        }
    }
}
