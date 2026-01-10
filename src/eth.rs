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
