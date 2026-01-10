pub const HW_TYPE_ETHERNET: u16 = 1;
pub const PROTO_TYPE_IPV4: u16 = 0x0800;
pub const OPCODE_REQUEST: u16 = 1;
pub const OPCODE_REPLY: u16 = 2;

pub const PACKET_LEN: usize = 28;

pub struct ArpPacket {
    pub opcode: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: [u8; 4],
    pub target_mac: [u8; 6],
    pub target_ip: [u8; 4],
}

impl ArpPacket {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < PACKET_LEN {
            return None;
        }
        let hw_type = u16::from_be_bytes([bytes[0], bytes[1]]);
        let proto_type = u16::from_be_bytes([bytes[2], bytes[3]]);
        let (hw_len, proto_len) = (bytes[4], bytes[5]);
        if hw_type != HW_TYPE_ETHERNET || proto_type != PROTO_TYPE_IPV4 || hw_len != 6 || proto_len != 4 {
            return None;
        }
        let opcode = u16::from_be_bytes([bytes[6], bytes[7]]);
        let mut sender_mac = [0u8; 6];
        sender_mac.copy_from_slice(&bytes[8..14]);
        let mut sender_ip = [0u8; 4];
        sender_ip.copy_from_slice(&bytes[14..18]);
        let mut target_mac = [0u8; 6];
        target_mac.copy_from_slice(&bytes[18..24]);
        let mut target_ip = [0u8; 4];
        target_ip.copy_from_slice(&bytes[24..28]);
        Some(Self {
            opcode,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        })
    }

    pub fn serialize(&self) -> [u8; PACKET_LEN] {
        let mut buf = [0u8; PACKET_LEN];
        buf[0..2].copy_from_slice(&HW_TYPE_ETHERNET.to_be_bytes());
        buf[2..4].copy_from_slice(&PROTO_TYPE_IPV4.to_be_bytes());
        buf[4] = 6;
        buf[5] = 4;
        buf[6..8].copy_from_slice(&self.opcode.to_be_bytes());
        buf[8..14].copy_from_slice(&self.sender_mac);
        buf[14..18].copy_from_slice(&self.sender_ip);
        buf[18..24].copy_from_slice(&self.target_mac);
        buf[24..28].copy_from_slice(&self.target_ip);
        buf
    }
}

/// An ARP reply claiming `our_ip` is at `our_mac`, replying to `request` —
/// or `None` if `request` isn't actually a request for `our_ip` (a reply
/// packet, or a request for some other address).
pub fn reply_to(request: &ArpPacket, our_mac: [u8; 6], our_ip: [u8; 4]) -> Option<ArpPacket> {
    if request.opcode != OPCODE_REQUEST || request.target_ip != our_ip {
        return None;
    }
    Some(ArpPacket {
        opcode: OPCODE_REPLY,
        sender_mac: our_mac,
        sender_ip: our_ip,
        target_mac: request.sender_mac,
        target_ip: request.sender_ip,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUR_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const OUR_IP: [u8; 4] = [10, 0, 0, 1];
    const PEER_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
    const PEER_IP: [u8; 4] = [10, 0, 0, 2];

    fn request_for(target_ip: [u8; 4]) -> ArpPacket {
        ArpPacket {
            opcode: OPCODE_REQUEST,
            sender_mac: PEER_MAC,
            sender_ip: PEER_IP,
            target_mac: [0; 6],
            target_ip,
        }
    }

    #[test]
    fn replies_to_a_request_for_our_ip() {
        let req = request_for(OUR_IP);
        let reply = reply_to(&req, OUR_MAC, OUR_IP).expect("should reply");
        assert_eq!(reply.opcode, OPCODE_REPLY);
        assert_eq!(reply.sender_mac, OUR_MAC);
        assert_eq!(reply.sender_ip, OUR_IP);
        assert_eq!(reply.target_mac, PEER_MAC);
        assert_eq!(reply.target_ip, PEER_IP);
    }

    #[test]
    fn ignores_a_request_for_a_different_ip() {
        let req = request_for([10, 0, 0, 99]);
        assert!(reply_to(&req, OUR_MAC, OUR_IP).is_none());
    }

    #[test]
    fn ignores_a_reply_packet() {
        let mut req = request_for(OUR_IP);
        req.opcode = OPCODE_REPLY;
        assert!(reply_to(&req, OUR_MAC, OUR_IP).is_none());
    }

    #[test]
    fn round_trips_through_wire_format() {
        let packet = ArpPacket {
            opcode: OPCODE_REQUEST,
            sender_mac: PEER_MAC,
            sender_ip: PEER_IP,
            target_mac: [0; 6],
            target_ip: OUR_IP,
        };
        let bytes = packet.serialize();
        let parsed = ArpPacket::parse(&bytes).expect("should parse what we just serialized");
        assert_eq!(parsed.opcode, OPCODE_REQUEST);
        assert_eq!(parsed.sender_mac, PEER_MAC);
        assert_eq!(parsed.sender_ip, PEER_IP);
        assert_eq!(parsed.target_ip, OUR_IP);
    }
}
