use super::segment::{FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_SYN, TcpSegment};

const OUR_WINDOW: u16 = 65535;

/// Simplified relative to full RFC 793: our server always closes
/// proactively right after sending its response (matching the
/// `Connection: close` header it advertises), so CLOSE_WAIT/LAST_ACK
/// collapse into one path, and CLOSED is immediate rather than a real
/// 2MSL TIME_WAIT delay — nothing here needs to survive that long.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum State {
    SynReceived,
    Established,
    FinWait1, // we've sent our FIN, waiting for it to be acked
    FinWait2, // our FIN was acked; waiting for the peer's FIN
    LastAck,  // peer FIN'd first; we ACKed it and sent our own FIN, waiting for the final ack
    Closed,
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
    our_seq: u32,        // next byte we will send
    peer_seq: u32,       // next byte we expect from the peer (our ack value)
    response_sent: bool, // guards against re-sending on a retransmitted request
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

fn ack_only(seq: u32, ack: u32) -> OutgoingSegment {
    OutgoingSegment {
        flags: FLAG_ACK,
        seq,
        ack,
        window: OUR_WINDOW,
        payload: Vec::new(),
    }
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
            response_sent: false,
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

    /// Feed one more segment for this connection. `response` is the bytes
    /// to send back the first time real request data arrives — this
    /// module doesn't know or care that it's HTTP, that's the caller's
    /// concern. Returns a reply to send, if any. When `state` becomes
    /// `Closed`, the caller should drop this connection from its table.
    pub fn on_segment(&mut self, seg: &TcpSegment, response: &[u8]) -> Option<OutgoingSegment> {
        self.peer_window = seg.window;
        match self.state {
            State::SynReceived => {
                if seg.has_flag(FLAG_ACK) && seg.ack == self.our_seq {
                    self.state = State::Established;
                }
                None
            }
            State::Established => {
                if seg.has_flag(FLAG_FIN) {
                    // Peer closing before/without us having responded yet.
                    // Our server always closes right back, so fold
                    // CLOSE_WAIT straight into sending our own FIN too.
                    self.peer_seq = self.peer_seq.wrapping_add(seg.payload.len() as u32).wrapping_add(1);
                    self.state = State::LastAck;
                    let reply = OutgoingSegment {
                        flags: FLAG_ACK | FLAG_FIN,
                        seq: self.our_seq,
                        ack: self.peer_seq,
                        window: OUR_WINDOW,
                        payload: Vec::new(),
                    };
                    self.our_seq = self.our_seq.wrapping_add(1);
                    return Some(reply);
                }

                if seg.payload.is_empty() || seg.seq != self.peer_seq || self.response_sent {
                    return None;
                }
                self.peer_seq = self.peer_seq.wrapping_add(seg.payload.len() as u32);
                self.response_sent = true;
                self.state = State::FinWait1;
                let reply = OutgoingSegment {
                    flags: FLAG_ACK | FLAG_PSH | FLAG_FIN,
                    seq: self.our_seq,
                    ack: self.peer_seq,
                    window: OUR_WINDOW,
                    payload: response.to_vec(),
                };
                self.our_seq = self.our_seq.wrapping_add(response.len() as u32).wrapping_add(1);
                Some(reply)
            }
            State::FinWait1 => {
                let acks_our_fin = seg.has_flag(FLAG_ACK) && seg.ack == self.our_seq;
                if seg.has_flag(FLAG_FIN) {
                    // Whether or not this segment also acks our FIN
                    // (simultaneous close vs. theirs arriving first),
                    // acking their FIN here is enough to call it done —
                    // see the module doc comment on the CLOSED simplification.
                    self.peer_seq = self.peer_seq.wrapping_add(1);
                    self.state = State::Closed;
                    return Some(ack_only(self.our_seq, self.peer_seq));
                }
                if acks_our_fin {
                    self.state = State::FinWait2;
                }
                None
            }
            State::FinWait2 => {
                if seg.has_flag(FLAG_FIN) {
                    self.peer_seq = self.peer_seq.wrapping_add(1);
                    self.state = State::Closed;
                    return Some(ack_only(self.our_seq, self.peer_seq));
                }
                None
            }
            State::LastAck => {
                if seg.has_flag(FLAG_ACK) && seg.ack == self.our_seq {
                    self.state = State::Closed;
                }
                None
            }
            State::Closed => None,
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

    fn data(seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        super::super::segment::build(5000, 80, seq, ack, FLAG_ACK | FLAG_PSH, 65535, payload, [10, 0, 0, 3], [10, 0, 0, 2])
    }

    fn fin(seq: u32, ack: u32) -> Vec<u8> {
        super::super::segment::build(5000, 80, seq, ack, FLAG_ACK | FLAG_FIN, 65535, &[], [10, 0, 0, 3], [10, 0, 0, 2])
    }

    fn established(peer_isn: u32) -> Connection {
        let syn_bytes = syn(peer_isn, 65535);
        let (mut conn, _reply) = Connection::accept_syn(&TcpSegment::parse(&syn_bytes).unwrap(), OUR_ISN);
        let ack_bytes = ack(peer_isn.wrapping_add(1), OUR_ISN.wrapping_add(1), 65535);
        conn.on_segment(&TcpSegment::parse(&ack_bytes).unwrap(), b"");
        conn
    }

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\n\r\n";

    /// Drives a connection through handshake + request/response, returning
    /// it positioned in FinWait1 with the sequence numbers that implies.
    fn in_fin_wait_1(peer_isn: u32, response: &[u8]) -> (Connection, u32, u32) {
        let mut conn = established(peer_isn);
        let request = data(peer_isn.wrapping_add(1), OUR_ISN.wrapping_add(1), REQUEST);
        conn.on_segment(&TcpSegment::parse(&request).unwrap(), response);
        let our_seq_after_fin = OUR_ISN.wrapping_add(1).wrapping_add(response.len() as u32).wrapping_add(1);
        let peer_seq_after_request = peer_isn.wrapping_add(1).wrapping_add(REQUEST.len() as u32);
        (conn, our_seq_after_fin, peer_seq_after_request)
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
        let result = conn.on_segment(&TcpSegment::parse(&ack_bytes).unwrap(), b"");

        assert_eq!(conn.state, State::Established);
        assert!(result.is_none(), "a plain ACK shouldn't itself trigger a reply");
    }

    #[test]
    fn wrong_ack_number_does_not_advance_state() {
        let syn_bytes = syn(500, 65535);
        let (mut conn, _reply) = Connection::accept_syn(&TcpSegment::parse(&syn_bytes).unwrap(), OUR_ISN);

        // Acks some sequence number that isn't ours+1 — e.g. a stray/replayed segment.
        let bad_ack_bytes = ack(501, 99999, 65535);
        conn.on_segment(&TcpSegment::parse(&bad_ack_bytes).unwrap(), b"");

        assert_eq!(conn.state, State::SynReceived);
    }

    #[test]
    fn request_data_gets_acked_and_a_response_sent_with_fin() {
        let mut conn = established(500);
        let request = data(501, OUR_ISN.wrapping_add(1), REQUEST);
        let reply = conn
            .on_segment(&TcpSegment::parse(&request).unwrap(), b"hello")
            .expect("request data should get a response");

        assert_eq!(reply.flags, FLAG_ACK | FLAG_PSH | FLAG_FIN);
        assert_eq!(reply.seq, OUR_ISN.wrapping_add(1));
        assert_eq!(reply.ack, 501 + REQUEST.len() as u32);
        assert_eq!(reply.payload, b"hello");
        assert_eq!(conn.state, State::FinWait1);
    }

    #[test]
    fn retransmitted_request_does_not_get_a_second_response() {
        let mut conn = established(500);
        let request = data(501, OUR_ISN.wrapping_add(1), REQUEST);
        let seg = TcpSegment::parse(&request).unwrap();
        assert!(conn.on_segment(&seg, b"hello").is_some());
        assert!(
            conn.on_segment(&seg, b"hello").is_none(),
            "a second copy of the same request (e.g. a retransmit) shouldn't re-trigger the response"
        );
    }

    #[test]
    fn out_of_order_data_is_ignored() {
        let mut conn = established(500);
        // Wrong starting sequence number — not what we're expecting next.
        let request = data(9999, OUR_ISN.wrapping_add(1), REQUEST);
        assert!(conn.on_segment(&TcpSegment::parse(&request).unwrap(), b"hello").is_none());
    }

    #[test]
    fn ack_of_our_fin_alone_moves_to_fin_wait_2() {
        let (mut conn, our_seq, peer_seq) = in_fin_wait_1(500, b"hello");
        let ack_bytes = ack(peer_seq, our_seq, 65535);
        let result = conn.on_segment(&TcpSegment::parse(&ack_bytes).unwrap(), b"");

        assert_eq!(conn.state, State::FinWait2);
        assert!(result.is_none());
    }

    #[test]
    fn peers_fin_after_fin_wait_2_closes_the_connection() {
        let (mut conn, our_seq, peer_seq) = in_fin_wait_1(500, b"hello");
        let ack_bytes = ack(peer_seq, our_seq, 65535);
        conn.on_segment(&TcpSegment::parse(&ack_bytes).unwrap(), b"");
        assert_eq!(conn.state, State::FinWait2);

        let fin_bytes = fin(peer_seq, our_seq);
        let reply = conn
            .on_segment(&TcpSegment::parse(&fin_bytes).unwrap(), b"")
            .expect("peer's FIN should get a final ack");

        assert_eq!(conn.state, State::Closed);
        assert_eq!(reply.flags, FLAG_ACK);
        assert_eq!(reply.ack, peer_seq.wrapping_add(1));
    }

    #[test]
    fn simultaneous_ack_and_fin_closes_the_connection_directly() {
        let (mut conn, our_seq, peer_seq) = in_fin_wait_1(500, b"hello");
        // Peer's close arrives as one segment that both acks our FIN and
        // carries their own — a real, common ordering, not just an edge case.
        let combined = fin(peer_seq, our_seq);
        let reply = conn.on_segment(&TcpSegment::parse(&combined).unwrap(), b"").expect("should ack and close");

        assert_eq!(conn.state, State::Closed);
        assert_eq!(reply.flags, FLAG_ACK);
    }

    #[test]
    fn peer_fin_before_any_response_still_closes_cleanly() {
        let mut conn = established(500);
        let fin_bytes = fin(501, OUR_ISN.wrapping_add(1));
        let reply = conn
            .on_segment(&TcpSegment::parse(&fin_bytes).unwrap(), b"")
            .expect("early FIN should get an ACK+FIN back");

        assert_eq!(reply.flags, FLAG_ACK | FLAG_FIN);
        assert_eq!(conn.state, State::LastAck);

        let final_ack = ack(502, reply.seq.wrapping_add(1), 65535);
        conn.on_segment(&TcpSegment::parse(&final_ack).unwrap(), b"");
        assert_eq!(conn.state, State::Closed);
    }
}
