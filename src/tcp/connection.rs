use super::segment::{FLAG_ACK, FLAG_SYN, TcpSegment};

const OUR_WINDOW: u16 = 65535;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum State {
    SynReceived,
    Established,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
pub struct ConnKey {
    pub peer_ip: [u8; 4],
    pub peer_port: u16,
    pub local_port: u16,
}

pub struct Connection {
    pub state: State,
    pub peer_window: u16,
    our_seq: u32,  // next byte we will send
    peer_seq: u32, // next byte we expect from the peer (our ack value)
}

/// A segment to send in response — plain fields; wire encoding and
/// IP/Ethernet wrapping happen in the caller, not here.
pub struct OutgoingSegment {
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub window: u16,
    pub payload: Vec<u8>,
}

impl Connection {
    /// A brand new connection replying to a SYN with our SYN-ACK, landing
    /// in SYN_RECEIVED. `our_isn` is our chosen initial sequence number.
    pub fn accept_syn(syn: &TcpSegment, our_isn: u32) -> (Self, OutgoingSegment) {
        let peer_seq = syn.seq.wrapping_add(1); // the SYN itself consumes one sequence number
        let conn = Self {
            state: State::SynReceived,
            peer_window: syn.window,
            our_seq: our_isn.wrapping_add(1), // our SYN also consumes one
            peer_seq,
        };
        let reply = OutgoingSegment {
            flags: FLAG_SYN | FLAG_ACK,
            seq: our_isn,
            ack: peer_seq,
            window: OUR_WINDOW,
            payload: Vec::new(),
        };
        (conn, reply)
    }

    /// Feed one more segment for this connection. Returns a reply to send,
    /// if any.
    pub fn on_segment(&mut self, seg: &TcpSegment) -> Option<OutgoingSegment> {
        self.peer_window = seg.window;
        match self.state {
            State::SynReceived => {
                if seg.has_flag(FLAG_ACK) && seg.ack == self.our_seq {
                    self.state = State::Established;
                }
                None
            }
            State::Established => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUR_ISN: u32 = 1000;

    fn syn(seq: u32, window: u16) -> Vec<u8> {
        super::super::segment::build(5000, 80, seq, 0, FLAG_SYN, window, &[], [10, 0, 0, 3], [10, 0, 0, 2])
    }

    fn ack(seq: u32, ack: u32, window: u16) -> Vec<u8> {
        super::super::segment::build(5000, 80, seq, ack, FLAG_ACK, window, &[], [10, 0, 0, 3], [10, 0, 0, 2])
    }

    #[test]
    fn accept_syn_produces_a_correct_syn_ack() {
        let syn_bytes = syn(500, 65535);
        let syn_seg = TcpSegment::parse(&syn_bytes).unwrap();
        let (conn, reply) = Connection::accept_syn(&syn_seg, OUR_ISN);

        assert_eq!(conn.state, State::SynReceived);
        assert_eq!(reply.flags, FLAG_SYN | FLAG_ACK);
        assert_eq!(reply.seq, OUR_ISN);
        assert_eq!(reply.ack, 501); // peer's ISN + 1
    }

    #[test]
    fn correct_final_ack_moves_to_established() {
        let syn_bytes = syn(500, 65535);
        let (mut conn, _reply) = Connection::accept_syn(&TcpSegment::parse(&syn_bytes).unwrap(), OUR_ISN);

        let ack_bytes = ack(501, OUR_ISN.wrapping_add(1), 65535);
        let result = conn.on_segment(&TcpSegment::parse(&ack_bytes).unwrap());

        assert_eq!(conn.state, State::Established);
        assert!(result.is_none(), "a plain ACK shouldn't itself trigger a reply");
    }

    #[test]
    fn wrong_ack_number_does_not_advance_state() {
        let syn_bytes = syn(500, 65535);
        let (mut conn, _reply) = Connection::accept_syn(&TcpSegment::parse(&syn_bytes).unwrap(), OUR_ISN);

        // Acks some sequence number that isn't ours+1 — e.g. a stray/replayed segment.
        let bad_ack_bytes = ack(501, 99999, 65535);
        conn.on_segment(&TcpSegment::parse(&bad_ack_bytes).unwrap());

        assert_eq!(conn.state, State::SynReceived);
    }
}
