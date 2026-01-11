pub const MIN_HEADER_LEN: usize = 20;

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_SYN: u8 = 0x02;
pub const FLAG_RST: u8 = 0x04;
pub const FLAG_PSH: u8 = 0x08;
pub const FLAG_ACK: u8 = 0x10;
pub const FLAG_URG: u8 = 0x20;

pub struct TcpSegment<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub payload: &'a [u8],
}

impl<'a> TcpSegment<'a> {
    /// Parses a TCP segment. Options (if any — data offset > 20 bytes) are
    /// skipped over, not interpreted; we don't act on MSS/SACK/window-scale
    /// etc., just need to find where the real payload starts.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < MIN_HEADER_LEN {
            return None;
        }
        let data_offset = (bytes[12] >> 4) as usize * 4;
        if data_offset < MIN_HEADER_LEN || bytes.len() < data_offset {
            return None;
        }
        Some(Self {
            src_port: u16::from_be_bytes([bytes[0], bytes[1]]),
            dst_port: u16::from_be_bytes([bytes[2], bytes[3]]),
            seq: u32::from_be_bytes(bytes[4..8].try_into().unwrap()),
            ack: u32::from_be_bytes(bytes[8..12].try_into().unwrap()),
            flags: bytes[13],
            window: u16::from_be_bytes([bytes[14], bytes[15]]),
            payload: &bytes[data_offset..],
        })
    }

    pub fn has_flag(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// Builds a TCP segment (no options — 20-byte header) with a correct
/// checksum, computed over the IPv4 pseudo-header per RFC 793.
#[allow(clippy::too_many_arguments)]
pub fn build(
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
) -> Vec<u8> {
    let mut seg = Vec::with_capacity(MIN_HEADER_LEN + payload.len());
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&dst_port.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack.to_be_bytes());
    seg.push(5 << 4); // data offset: 5 words = 20 bytes, no options
    seg.push(flags);
    seg.extend_from_slice(&window.to_be_bytes());
    seg.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    seg.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer (unused)
    seg.extend_from_slice(payload);

    let csum = pseudo_header_checksum(&seg, src_ip, dst_ip);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

/// The Internet checksum (see `ipv4::checksum`) computed over a
/// pseudo-header (src/dst IP, protocol, TCP length) followed by the
/// segment itself — TCP's checksum covers fields IP doesn't, so it can't
/// just be a checksum of the segment bytes alone.
fn pseudo_header_checksum(segment: &[u8], src_ip: [u8; 4], dst_ip: [u8; 4]) -> u16 {
    let mut buf = Vec::with_capacity(12 + segment.len());
    buf.extend_from_slice(&src_ip);
    buf.extend_from_slice(&dst_ip);
    buf.push(0);
    buf.push(crate::ipv4::PROTO_TCP);
    buf.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    buf.extend_from_slice(segment);
    crate::ipv4::checksum(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC_IP: [u8; 4] = [10, 0, 0, 2];
    const DST_IP: [u8; 4] = [10, 0, 0, 3];

    #[test]
    fn build_then_parse_round_trips() {
        let seg = build(80, 5000, 100, 200, FLAG_SYN | FLAG_ACK, 65535, b"hello", SRC_IP, DST_IP);
        let parsed = TcpSegment::parse(&seg).expect("should parse what we just built");
        assert_eq!(parsed.src_port, 80);
        assert_eq!(parsed.dst_port, 5000);
        assert_eq!(parsed.seq, 100);
        assert_eq!(parsed.ack, 200);
        assert!(parsed.has_flag(FLAG_SYN));
        assert!(parsed.has_flag(FLAG_ACK));
        assert!(!parsed.has_flag(FLAG_FIN));
        assert_eq!(parsed.window, 65535);
        assert_eq!(parsed.payload, b"hello");
    }

    #[test]
    fn checksum_is_internally_consistent() {
        let seg = build(80, 5000, 1, 1, FLAG_SYN, 65535, &[], SRC_IP, DST_IP);
        assert_eq!(pseudo_header_checksum(&seg, SRC_IP, DST_IP), 0);
    }

    #[test]
    fn checksum_is_internally_consistent_with_odd_length_payload() {
        let seg = build(80, 5000, 1, 1, FLAG_ACK | FLAG_PSH, 65535, b"odd", SRC_IP, DST_IP);
        assert_eq!(pseudo_header_checksum(&seg, SRC_IP, DST_IP), 0);
    }

    #[test]
    fn rejects_a_segment_shorter_than_its_declared_header_length() {
        let mut seg = build(80, 5000, 1, 1, FLAG_SYN, 65535, &[], SRC_IP, DST_IP);
        seg[12] = 6 << 4; // claims a 24-byte header, but the segment is only 20
        assert!(TcpSegment::parse(&seg).is_none());
    }

    #[test]
    fn rejects_too_short_input() {
        assert!(TcpSegment::parse(&[0u8; 10]).is_none());
    }
}
