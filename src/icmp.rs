pub const TYPE_ECHO_REPLY: u8 = 0;
pub const TYPE_ECHO_REQUEST: u8 = 8;
pub const HEADER_LEN: usize = 8;

pub struct IcmpEcho<'a> {
    pub icmp_type: u8,
    pub identifier: u16,
    pub sequence: u16,
    pub data: &'a [u8],
}

impl<'a> IcmpEcho<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < HEADER_LEN {
            return None;
        }
        Some(Self {
            icmp_type: bytes[0],
            identifier: u16::from_be_bytes([bytes[4], bytes[5]]),
            sequence: u16::from_be_bytes([bytes[6], bytes[7]]),
            data: &bytes[HEADER_LEN..],
        })
    }
}

/// An echo reply to `request` — `None` if `request` isn't actually an echo
/// request (e.g. some other ICMP message type we don't handle).
pub fn reply_to(request: &IcmpEcho) -> Option<Vec<u8>> {
    if request.icmp_type != TYPE_ECHO_REQUEST {
        return None;
    }
    let mut buf = Vec::with_capacity(HEADER_LEN + request.data.len());
    buf.push(TYPE_ECHO_REPLY);
    buf.push(0); // code
    buf.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    buf.extend_from_slice(&request.identifier.to_be_bytes());
    buf.extend_from_slice(&request.sequence.to_be_bytes());
    buf.extend_from_slice(request.data);

    // ICMP uses the same Internet checksum as IPv4, over the ICMP message
    // itself (no pseudo-header, unlike UDP/TCP).
    let csum = crate::ipv4::checksum(&buf);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_to_an_echo_request() {
        let request = IcmpEcho {
            icmp_type: TYPE_ECHO_REQUEST,
            identifier: 0x1234,
            sequence: 7,
            data: b"ping-payload",
        };
        let reply = reply_to(&request).expect("should reply to an echo request");
        let parsed = IcmpEcho::parse(&reply).expect("reply should itself parse");
        assert_eq!(parsed.icmp_type, TYPE_ECHO_REPLY);
        assert_eq!(parsed.identifier, 0x1234);
        assert_eq!(parsed.sequence, 7);
        assert_eq!(parsed.data, b"ping-payload");
        assert_eq!(crate::ipv4::checksum(&reply), 0, "reply's own checksum field should be internally consistent");
    }

    #[test]
    fn ignores_non_echo_request_types() {
        let not_a_request = IcmpEcho {
            icmp_type: TYPE_ECHO_REPLY,
            identifier: 1,
            sequence: 1,
            data: &[],
        };
        assert!(reply_to(&not_a_request).is_none());
    }
}
