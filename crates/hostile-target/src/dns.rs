use std::io;
use std::net::Ipv4Addr;

use tokio::net::UdpSocket;

use crate::BASE_DOMAIN;

const HEADER_BYTES: usize = 12;
const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_MX: u16 = 15;
const TYPE_TXT: u16 = 16;
const CLASS_IN: u16 = 1;
const TTL_SECONDS: u32 = 30;
const MAX_PACKET: usize = 512;
const POINTER_TO_QUESTION: [u8; 2] = [0xc0, 0x0c];

pub const REBIND_HOST: &str = "rebind.target.test";
pub const DANGLING_HOST: &str = "old.target.test";
pub const DANGLING_TARGET: &str = "ghost-app.azurewebsites.net";
pub const MISSING_HOST: &str = "missing.target.test";
pub const METADATA_ADDRESS: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
pub const ALIAS_HOST: &str = "alias.target.test";
pub const ALIAS_TARGET: &str = "origin-backend.target.test";
pub const NS_HOST: &str = "ns1.target.test";
pub const MX_HOST: &str = "mail.target.test";
pub const SPF_RECORD: &str = "v=spf1 include:spf.target.test -all";

pub async fn bind(address: &str) -> io::Result<UdpSocket> {
    UdpSocket::bind(address).await
}

pub async fn serve(socket: UdpSocket) -> io::Result<()> {
    let mut buffer = vec![0_u8; MAX_PACKET];
    loop {
        let (length, peer) = socket.recv_from(&mut buffer).await?;
        let Some(query) = buffer.get(..length) else {
            continue;
        };
        if let Some(response) = answer(query) {
            let _ = socket.send_to(&response, peer).await;
        }
    }
}

struct Question {
    name: String,
    qtype: u16,
    end: usize,
}

fn parse_question(packet: &[u8]) -> Option<Question> {
    if packet.len() < HEADER_BYTES || u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]) != 1 {
        return None;
    }
    let mut position = HEADER_BYTES;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let length = usize::from(*packet.get(position)?);
        position = position.checked_add(1)?;
        if length == 0 {
            break;
        }
        if length > 63 || labels.len() > 20 {
            return None;
        }
        let end = position.checked_add(length)?;
        labels.push(String::from_utf8_lossy(packet.get(position..end)?).to_ascii_lowercase());
        position = end;
    }
    let qtype = u16::from_be_bytes([
        *packet.get(position)?,
        *packet.get(position.checked_add(1)?)?,
    ]);
    let end = position.checked_add(4)?;
    packet.get(..end)?;
    Some(Question {
        name: labels.join("."),
        qtype,
        end,
    })
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|label| !label.is_empty()) {
        if let Ok(length) = u8::try_from(label.len()) {
            out.push(length);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out
}

fn in_zone(name: &str) -> bool {
    name == BASE_DOMAIN || name.ends_with(&format!(".{BASE_DOMAIN}"))
}

enum Record {
    A(Ipv4Addr),
    Cname(&'static str),
    Ns(&'static str),
    Mx(&'static str),
    Txt(&'static str),
}

fn records_for(name: &str, qtype: u16) -> Option<Vec<Record>> {
    if !in_zone(name) || name == MISSING_HOST {
        return None;
    }
    if name == DANGLING_HOST {
        return Some(if matches!(qtype, TYPE_A | TYPE_CNAME) {
            vec![Record::Cname(DANGLING_TARGET)]
        } else {
            Vec::new()
        });
    }
    if name == ALIAS_HOST && matches!(qtype, TYPE_A | TYPE_CNAME) {
        return Some(vec![Record::Cname(ALIAS_TARGET)]);
    }
    if name == BASE_DOMAIN {
        match qtype {
            TYPE_NS => return Some(vec![Record::Ns(NS_HOST)]),
            TYPE_MX => return Some(vec![Record::Mx(MX_HOST)]),
            TYPE_TXT => return Some(vec![Record::Txt(SPF_RECORD)]),
            _ => {}
        }
    }
    if qtype != TYPE_A {
        return Some(Vec::new());
    }
    if name == REBIND_HOST {
        return Some(vec![Record::A(METADATA_ADDRESS)]);
    }
    Some(vec![Record::A(Ipv4Addr::LOCALHOST)])
}

fn push_record(response: &mut Vec<u8>, record_type: u16, data: &[u8]) -> Option<()> {
    let length = u16::try_from(data.len()).ok()?;
    response.extend_from_slice(&record_type.to_be_bytes());
    response.extend_from_slice(&CLASS_IN.to_be_bytes());
    response.extend_from_slice(&TTL_SECONDS.to_be_bytes());
    response.extend_from_slice(&length.to_be_bytes());
    response.extend_from_slice(data);
    Some(())
}

fn answer(query: &[u8]) -> Option<Vec<u8>> {
    let question = parse_question(query)?;
    let records = records_for(&question.name, question.qtype);
    let mut response = Vec::with_capacity(128);
    response.extend_from_slice(query.get(..2)?);
    let rcode: u8 = if records.is_some() { 0 } else { 3 };
    response.extend_from_slice(&[0x85, 0x80 | rcode]);
    let count = records.as_ref().map_or(0, Vec::len);
    let count = u16::try_from(count).ok()?;
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&count.to_be_bytes());
    response.extend_from_slice(&[0, 0, 0, 0]);
    response.extend_from_slice(query.get(HEADER_BYTES..question.end)?);
    for record in records.unwrap_or_default() {
        response.extend_from_slice(&POINTER_TO_QUESTION);
        match record {
            Record::A(address) => {
                response.extend_from_slice(&TYPE_A.to_be_bytes());
                response.extend_from_slice(&CLASS_IN.to_be_bytes());
                response.extend_from_slice(&TTL_SECONDS.to_be_bytes());
                response.extend_from_slice(&4_u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
            Record::Cname(target) => push_record(&mut response, TYPE_CNAME, &encode_name(target))?,
            Record::Ns(target) => push_record(&mut response, TYPE_NS, &encode_name(target))?,
            Record::Mx(target) => {
                let mut data = 10_u16.to_be_bytes().to_vec();
                data.extend_from_slice(&encode_name(target));
                push_record(&mut response, TYPE_MX, &data)?;
            }
            Record::Txt(text) => {
                let mut data = vec![u8::try_from(text.len()).ok()?];
                data.extend_from_slice(text.as_bytes());
                push_record(&mut response, TYPE_TXT, &data)?;
            }
        }
    }
    Some(response)
}
