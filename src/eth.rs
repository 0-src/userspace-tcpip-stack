pub const MAC_LEN: usize = 6;
pub const HEADER_LEN: usize = 14;

pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV4: u16 = 0x0800;

pub struct EthernetFrame<'a> {
    pub dst: [u8; MAC_LEN],
    pub src: [u8; MAC_LEN],
    pub ethertype: u16,
    pub payload: &'a [u8],
}

impl<'a> EthernetFrame<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < HEADER_LEN {
            return None;
        }
        let mut dst = [0u8; MAC_LEN];
        let mut src = [0u8; MAC_LEN];
        dst.copy_from_slice(&bytes[0..6]);
        src.copy_from_slice(&bytes[6..12]);
        let ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
        Some(Self {
            dst,
            src,
            ethertype,
            payload: &bytes[HEADER_LEN..],
        })
    }
}

pub fn format_mac(mac: &[u8; MAC_LEN]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

pub fn build_frame(dst: [u8; MAC_LEN], src: [u8; MAC_LEN], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_then_parse_round_trips() {
        let dst = [1, 2, 3, 4, 5, 6];
        let src = [0xa, 0xb, 0xc, 0xd, 0xe, 0xf];
        let frame = build_frame(dst, src, ETHERTYPE_ARP, &[9, 9, 9]);
        let parsed = EthernetFrame::parse(&frame).expect("should parse what we just built");
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.ethertype, ETHERTYPE_ARP);
        assert_eq!(parsed.payload, &[9, 9, 9]);
    }
}
