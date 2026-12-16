use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::path::Path;

use super::{
    DNSSECRData, DigestType, DnssecSigner, Message, OffsetDateTime, PARENT, RData, Record,
    RecordType, Scenario, SignedZone, delegation, encrypted_peer, signed, zone_signer,
};

pub async fn serve(scenario: &str, anchor: &Path) -> io::Result<()> {
    let scenario = match scenario {
        "signed" => Scenario::Signed,
        "altered_signature" => Scenario::AlteredSignature,
        "wrong_delegation_key" => Scenario::WrongDelegationKey,
        "insecure_delegation" => Scenario::InsecureDelegation,
        _ => return Err(io::Error::other("unknown reference scenario")),
    };
    let root = zone_signer(".")?;
    let com = zone_signer("com.")?;
    let parent = zone_signer(PARENT)?;
    let zone = SignedZone::with_parent(&parent)?;
    let inception = OffsetDateTime::now_utc() - std::time::Duration::from_secs(60);
    let dnskey = |signer: &DnssecSigner| -> io::Result<Vec<Record>> {
        signed(
            signer,
            signer.signer_name(),
            RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey())),
            inception,
        )
    };
    let root_key = dnskey(&root)?;
    let com_key = dnskey(&com)?;
    let com_ds = delegation(&root, &com, inception)?;
    let parent_ds = delegation(&com, &parent, inception)?;

    let socket = tokio::net::UdpSocket::bind("127.0.0.12:8854").await?;
    write_anchor(&root, anchor)?;
    let mut buffer = [0; 4096];
    loop {
        let (size, from) = socket.recv_from(&mut buffer).await?;
        let message = Message::from_vec(&buffer[..size]).map_err(io::Error::other)?;
        let [question] = message.queries.as_slice() else {
            return Err(io::Error::other("expected one reference peer question"));
        };
        let name = question.name().to_ascii();
        let kind = question.query_type();
        let records = match (name.as_str(), kind) {
            (".", RecordType::DNSKEY) => Some(&root_key),
            ("com.", RecordType::DNSKEY) => Some(&com_key),
            ("com.", RecordType::DS) => Some(&com_ds),
            (PARENT, RecordType::DS) => Some(&parent_ds),
            _ => None,
        };
        let reply = if let Some(records) = records {
            let mut reply = encrypted_peer::response(&message, question);
            reply.add_answers(records.iter().cloned());
            reply
        } else {
            zone.respond(scenario, &message, question)?
        };
        let mut output = io::stdout().lock();
        let observation = serde_json::json!({
            "name": name,
            "type": u16::from(kind),
            "source": from.ip(),
            "rd": message.metadata.recursion_desired,
            "do": message.edns.as_ref().is_some_and(|edns| edns.flags().dnssec_ok),
            "cd": message.metadata.checking_disabled,
        });
        writeln!(output, "{observation}")?;
        output.flush()?;
        drop(output);
        socket
            .send_to(&reply.to_vec().map_err(io::Error::other)?, from)
            .await?;
    }
}

fn write_anchor(root: &DnssecSigner, anchor: &Path) -> io::Result<()> {
    let public = root.key().to_public_key().map_err(io::Error::other)?;
    let ds = super::DS::from_key(&public, root.signer_name(), DigestType::SHA256)
        .map_err(io::Error::other)?;
    let mut digest = String::new();
    for byte in ds.digest() {
        write!(&mut digest, "{byte:02x}").expect("writing hex to a string");
    }
    let temporary = anchor.with_extension("tmp");
    std::fs::write(
        &temporary,
        format!(
            "<TrustAnchor><KeyDigest><KeyTag>{}</KeyTag><Algorithm>15</Algorithm><DigestType>2</DigestType><Digest>{digest}</Digest></KeyDigest></TrustAnchor>",
            ds.key_tag(),
        ),
    )?;
    std::fs::rename(temporary, anchor)
}
