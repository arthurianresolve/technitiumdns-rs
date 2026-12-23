use hickory_proto::op::Message;
use tdns_wire::datagram::Datagram;

fn message_mut(packet: &mut Datagram) -> &mut Message {
    &mut packet.0
}

fn main() {}
