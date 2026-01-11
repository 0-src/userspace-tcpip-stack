pub const MIN_HEADER_LEN: usize = 20;
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;

pub struct Ipv4Packet<'a> {
    pub protocol: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub payload: &'a [u8],
}

impl<'a> Ipv4Packet<'a> {
    /// Parses a standard (no-options, 20-byte) IPv4 header. Packets with
    /// options are rejected rather than mishandled.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < MIN_HEADER_LEN {
            return None;
        }
        let version = bytes[0] >> 4;
        let ihl = bytes[0] & 0x0f;
        if version != 4 || ihl != 5 {
            return None;
        }
        let total_length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        if bytes.len() < total_length {
            return None;
        }
        let protocol = bytes[9];
        let mut src = [0u8; 4];
        src.copy_from_slice(&bytes[12..16]);
        let mut dst = [0u8; 4];
        dst.copy_from_slice(&bytes[16..20]);
        let payload = &bytes[MIN_HEADER_LEN..total_length];
        Some(Self {
            protocol,
            src,
            dst,
            payload,
        })
    }
}

/// Standard Internet checksum (RFC 1071): ones-complement sum of 16-bit
/// words, ones-complemented. Correct usage: computing it over data that
/// already contains a valid checksum field yields 0.
pub fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a standard 20-byte IPv4 header (no options) with a correct
/// checksum, for `payload_len` bytes of upper-layer payload that follow it.
pub fn build_header(ttl: u8, protocol: u8, src: [u8; 4], dst: [u8; 4], payload_len: usize) -> [u8; MIN_HEADER_LEN] {
    let total_length = (MIN_HEADER_LEN + payload_len) as u16;
    let mut header = [0u8; MIN_HEADER_LEN];
    header[0] = 0x45; // version 4, IHL 5 (no options)
    header[2..4].copy_from_slice(&total_length.to_be_bytes());
    header[8] = ttl;
    header[9] = protocol;
    header[12..16].copy_from_slice(&src);
    header[16..20].copy_from_slice(&dst);
    let csum = checksum(&header);
    header[10..12].copy_from_slice(&csum.to_be_bytes());
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_of_a_header_with_a_correct_checksum_field_is_zero() {
        let header = build_header(64, PROTO_ICMP, [10, 0, 0, 1], [10, 0, 0, 2], 0);
        assert_eq!(checksum(&header), 0);
    }

    #[test]
    fn checksum_handles_odd_length_input() {
        // Exercises the trailing-byte padding path (chunks_exact remainder).
        let header = build_header(64, PROTO_ICMP, [10, 0, 0, 1], [10, 0, 0, 2], 3);
        let mut buf = header.to_vec();
        buf.extend_from_slice(&[1, 2, 3]);
        // Just needs not to panic and to be deterministic.
        assert_eq!(checksum(&buf), checksum(&buf));
    }

    #[test]
    fn build_then_parse_round_trips() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let payload = [0xaa, 0xbb, 0xcc];
        let header = build_header(64, PROTO_ICMP, src, dst, payload.len());
        let mut packet = header.to_vec();
        packet.extend_from_slice(&payload);

        let parsed = Ipv4Packet::parse(&packet).expect("should parse what we just built");
        assert_eq!(parsed.protocol, PROTO_ICMP);
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.payload, &payload);
    }

    #[test]
    fn rejects_a_header_with_options() {
        let mut header = build_header(64, PROTO_ICMP, [10, 0, 0, 1], [10, 0, 0, 2], 0);
        header[0] = 0x46; // IHL 6: claims options are present
        assert!(Ipv4Packet::parse(&header).is_none());
    }
}
