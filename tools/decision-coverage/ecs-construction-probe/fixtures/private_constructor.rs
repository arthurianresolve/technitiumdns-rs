use hickory_proto::op::{Message, MessageType, OpCode};
use tdns_wire::datagram::Datagram;

fn main() {
    let message = Message::new(0, MessageType::Query, OpCode::Query);
    let _packet = Datagram(message);
}
