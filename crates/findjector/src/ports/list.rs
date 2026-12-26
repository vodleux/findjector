use std::collections::BTreeSet;

use crate::messages;

use super::question::Question;

const EXTENDED_LIMIT: u16 = 1_024;
const EVERY_PORT: &str = "all";
const MAX_SPEC_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Habit {
    Greets,
    GreetsOverTls,
    Answers(Question),
    Web,
    WebOverTls,
    Quiet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownPort {
    pub port: u16,
    pub service: &'static str,
    pub habit: Habit,
}

const fn known_port(port: u16, service: &'static str, habit: Habit) -> KnownPort {
    KnownPort {
        port,
        service,
        habit,
    }
}

const KNOWN: &[KnownPort] = &[
    known_port(21, "ftp", Habit::Greets),
    known_port(22, "ssh", Habit::Greets),
    known_port(23, "telnet", Habit::Greets),
    known_port(25, "smtp", Habit::Greets),
    known_port(53, "dns", Habit::Quiet),
    known_port(80, "http", Habit::Web),
    known_port(81, "http", Habit::Web),
    known_port(88, "kerberos", Habit::Quiet),
    known_port(110, "pop3", Habit::Greets),
    known_port(111, "rpcbind", Habit::Quiet),
    known_port(135, "msrpc", Habit::Quiet),
    known_port(139, "netbios", Habit::Quiet),
    known_port(143, "imap", Habit::Greets),
    known_port(179, "bgp", Habit::Quiet),
    known_port(389, "ldap", Habit::Quiet),
    known_port(443, "https", Habit::WebOverTls),
    known_port(444, "https", Habit::WebOverTls),
    known_port(445, "smb", Habit::Answers(Question::Smb)),
    known_port(465, "smtp", Habit::GreetsOverTls),
    known_port(514, "shell", Habit::Quiet),
    known_port(548, "afp", Habit::Quiet),
    known_port(554, "rtsp", Habit::Quiet),
    known_port(587, "smtp", Habit::Greets),
    known_port(631, "http", Habit::Web),
    known_port(636, "ldaps", Habit::Quiet),
    known_port(873, "rsync", Habit::Greets),
    known_port(902, "vmware-auth", Habit::Greets),
    known_port(990, "ftp", Habit::GreetsOverTls),
    known_port(993, "imap", Habit::GreetsOverTls),
    known_port(995, "pop3", Habit::GreetsOverTls),
    known_port(1080, "socks", Habit::Quiet),
    known_port(1099, "java-rmi", Habit::Quiet),
    known_port(1433, "mssql", Habit::Answers(Question::Mssql)),
    known_port(1521, "oracle-db", Habit::Quiet),
    known_port(1723, "pptp", Habit::Quiet),
    known_port(1883, "mqtt", Habit::Quiet),
    known_port(2049, "nfs", Habit::Quiet),
    known_port(2082, "http", Habit::Web),
    known_port(2083, "https", Habit::WebOverTls),
    known_port(2086, "http", Habit::Web),
    known_port(2087, "https", Habit::WebOverTls),
    known_port(2095, "http", Habit::Web),
    known_port(2096, "https", Habit::WebOverTls),
    known_port(2121, "ftp", Habit::Greets),
    known_port(2181, "zookeeper", Habit::Answers(Question::Zookeeper)),
    known_port(2222, "ssh", Habit::Greets),
    known_port(2375, "http", Habit::Web),
    known_port(2376, "https", Habit::WebOverTls),
    known_port(2379, "http", Habit::Web),
    known_port(3000, "http", Habit::Web),
    known_port(3001, "http", Habit::Web),
    known_port(3128, "http", Habit::Web),
    known_port(3306, "mysql", Habit::Greets),
    known_port(3389, "rdp", Habit::Answers(Question::Rdp)),
    known_port(4190, "sieve", Habit::Greets),
    known_port(4443, "https", Habit::WebOverTls),
    known_port(4848, "https", Habit::WebOverTls),
    known_port(5000, "http", Habit::Web),
    known_port(5001, "https", Habit::WebOverTls),
    known_port(5060, "sip", Habit::Quiet),
    known_port(5222, "xmpp", Habit::Quiet),
    known_port(5432, "postgresql", Habit::Answers(Question::Postgres)),
    known_port(5601, "http", Habit::Web),
    known_port(5672, "amqp", Habit::Answers(Question::Amqp)),
    known_port(5900, "vnc", Habit::Greets),
    known_port(5901, "vnc", Habit::Greets),
    known_port(5984, "http", Habit::Web),
    known_port(5985, "http", Habit::Web),
    known_port(5986, "https", Habit::WebOverTls),
    known_port(6379, "redis", Habit::Answers(Question::Redis)),
    known_port(6443, "https", Habit::WebOverTls),
    known_port(7001, "http", Habit::Web),
    known_port(7443, "https", Habit::WebOverTls),
    known_port(7474, "http", Habit::Web),
    known_port(8000, "http", Habit::Web),
    known_port(8006, "https", Habit::WebOverTls),
    known_port(8008, "http", Habit::Web),
    known_port(8009, "ajp", Habit::Quiet),
    known_port(8069, "http", Habit::Web),
    known_port(8080, "http", Habit::Web),
    known_port(8081, "http", Habit::Web),
    known_port(8086, "http", Habit::Web),
    known_port(8088, "http", Habit::Web),
    known_port(8089, "https", Habit::WebOverTls),
    known_port(8090, "http", Habit::Web),
    known_port(8123, "http", Habit::Web),
    known_port(8161, "http", Habit::Web),
    known_port(8200, "http", Habit::Web),
    known_port(8443, "https", Habit::WebOverTls),
    known_port(8500, "http", Habit::Web),
    known_port(8834, "https", Habit::WebOverTls),
    known_port(8880, "http", Habit::Web),
    known_port(8888, "http", Habit::Web),
    known_port(8983, "http", Habit::Web),
    known_port(9000, "http", Habit::Web),
    known_port(9001, "http", Habit::Web),
    known_port(9042, "cassandra", Habit::Quiet),
    known_port(9090, "http", Habit::Web),
    known_port(9092, "kafka", Habit::Quiet),
    known_port(9200, "http", Habit::Web),
    known_port(9300, "elasticsearch-nodes", Habit::Quiet),
    known_port(9418, "git", Habit::Quiet),
    known_port(9443, "https", Habit::WebOverTls),
    known_port(10000, "https", Habit::WebOverTls),
    known_port(10250, "https", Habit::WebOverTls),
    known_port(11211, "memcached", Habit::Answers(Question::Memcached)),
    known_port(15672, "http", Habit::Web),
    known_port(27017, "mongodb", Habit::Answers(Question::Mongodb)),
    known_port(33060, "mysqlx", Habit::Greets),
    known_port(61616, "activemq", Habit::Greets),
];

const NEVER_WRITTEN_TO: [(u16, u16); 14] = [
    (102, 102),
    (502, 502),
    (515, 515),
    (789, 789),
    (1911, 1911),
    (1962, 1962),
    (2404, 2404),
    (4911, 4911),
    (5094, 5094),
    (9100, 9107),
    (9600, 9600),
    (20000, 20000),
    (44818, 44818),
    (47808, 47808),
];

pub fn known(port: u16) -> Option<&'static KnownPort> {
    KNOWN
        .binary_search_by_key(&port, |entry| entry.port)
        .ok()
        .and_then(|index| KNOWN.get(index))
}

pub fn may_write_to(port: u16) -> bool {
    !NEVER_WRITTEN_TO
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&port))
}

pub fn common() -> Vec<u16> {
    KNOWN.iter().map(|entry| entry.port).collect()
}

pub fn extended() -> Vec<u16> {
    let ports: BTreeSet<u16> = (1..=EXTENDED_LIMIT)
        .chain(KNOWN.iter().map(|entry| entry.port))
        .collect();
    ports.into_iter().collect()
}

fn parse_port(text: &str) -> Option<u16> {
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse::<u16>().ok())
        .flatten()
        .filter(|port| *port > 0)
}

pub fn parse(spec: &str) -> Result<Vec<u16>, String> {
    if spec.trim().eq_ignore_ascii_case(EVERY_PORT) {
        return Ok((1..=u16::MAX).collect());
    }
    let mut ports = BTreeSet::new();
    if spec.len() > MAX_SPEC_BYTES {
        return Err(messages::PORT_LIST_FORMAT.to_owned());
    }
    for part in spec.split(',').map(str::trim) {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        match (parse_port(first.trim()), parse_port(last.trim())) {
            (Some(first), Some(last)) if first <= last => ports.extend(first..=last),
            _ => return Err(messages::port_list_invalid(part)),
        }
    }
    Ok(ports.into_iter().collect())
}

pub fn describe(ports: &[u16]) -> String {
    let mut parts: Vec<(u16, u16)> = Vec::new();
    for port in ports {
        match parts.last_mut() {
            Some((_, last)) if last.checked_add(1) == Some(*port) => *last = *port,
            _ => parts.push((*port, *port)),
        }
    }
    let texts: Vec<String> = parts
        .iter()
        .map(|(first, last)| {
            if first == last {
                first.to_string()
            } else {
                format!("{first}-{last}")
            }
        })
        .collect();
    texts.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_list_is_sorted_unique_and_about_a_hundred_ports() {
        let ports = common();
        assert!(ports.is_sorted_by(|left, right| left < right));
        assert!((90..=130).contains(&ports.len()), "{}", ports.len());
        for port in ports {
            assert_eq!(known(port).unwrap().port, port);
            assert!(may_write_to(port), "{port}");
        }
        assert!(known(9100).is_none());
        assert!(known(1).is_none());
    }

    #[test]
    fn printers_and_control_systems_are_never_written_to() {
        for port in [102, 502, 515, 9100, 9107, 20000, 47808] {
            assert!(!may_write_to(port), "{port}");
        }
        for port in [80, 9099, 9108, 12345] {
            assert!(may_write_to(port), "{port}");
        }
    }

    #[test]
    fn port_lists_are_parsed_and_checked() {
        assert_eq!(parse("80").unwrap(), [80]);
        assert_eq!(parse("443, 22,80-82,81").unwrap(), [22, 80, 81, 82, 443]);
        let every = parse("1-65535").unwrap();
        assert_eq!((every.len(), every[0]), (65_535, 1));
        for word in ["all", "ALL", " all "] {
            assert_eq!(parse(word).unwrap(), every);
        }
        for bad in [
            "", ",", "0", "65536", "80-", "-80", "90-80", "http", "+80", "80,,81", "1-2-3", "0-5",
            "²", "all,22", "al",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert!(parse(&"1,".repeat(4_000)).is_err());
    }

    #[test]
    fn a_described_list_reads_back_unchanged() {
        assert_eq!(describe(&[]), "");
        assert_eq!(describe(&[22]), "22");
        assert_eq!(
            describe(&[21, 22, 23, 25, 65_534, 65_535]),
            "21-23,25,65534-65535"
        );
        for ports in [common(), extended(), parse("1-65535").unwrap()] {
            assert_eq!(parse(&describe(&ports)).unwrap(), ports);
        }
    }

    #[test]
    fn the_extended_list_adds_every_low_port() {
        let ports = extended();
        assert!(ports.is_sorted());
        assert_eq!(ports.first(), Some(&1));
        assert!(ports.contains(&1_024) && ports.contains(&27_017));
        assert!(!ports.contains(&1_025));
    }
}
