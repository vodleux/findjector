use super::question::Question;

const MAX_LINES: usize = 12;
const MAX_TEXT_BYTES: usize = 1_024;
const MAX_VERSION_BYTES: usize = 96;
const TELNET_COMMAND: u8 = 0xff;
const MYSQL_PROTOCOL: u8 = 10;
const MYSQL_ERROR: u8 = 0xff;
const MYSQLX_NOTICE: u8 = 11;
const VNC_VERSION_BYTES: usize = 12;
const FTP_PORTS: [u16; 4] = [21, 990, 2121, 8021];
const SMTP_PORTS: [u16; 5] = [25, 465, 587, 2525, 1025];
const NNTP_PORTS: [u16; 2] = [119, 563];

pub const UNKNOWN: &str = "unknown";
pub const WEB: &str = "http";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Unstated,
    Open,
    LoginRequired,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Greeting {
    pub service: &'static str,
    pub text: String,
    pub access: Access,
}

impl Greeting {
    fn new(service: &'static str, text: &str) -> Self {
        Self {
            service,
            text: text.to_owned(),
            access: Access::Unstated,
        }
    }

    pub fn is_recognised(&self) -> bool {
        self.service != UNKNOWN
    }

    pub fn follow_up(&self) -> Option<Question> {
        (self.service == "vnc" && self.access == Access::Unstated).then_some(Question::Vnc)
    }

    pub fn offers_old_ssh_protocol(&self) -> bool {
        self.service == "ssh"
            && self
                .text
                .strip_prefix("SSH-1.")
                .is_some_and(|rest| rest.starts_with(|ch: char| ch.is_ascii_digit()))
    }
}

pub fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn mysql_payload(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let [first, second, third, 0, payload @ ..] = bytes else {
        return None;
    };
    let size = usize::try_from(u32::from_le_bytes([*first, *second, *third, 0])).ok()?;
    (4..=4_096).contains(&size).then_some((size, payload))
}

fn mysql(bytes: &[u8]) -> Option<Greeting> {
    let (_, payload) = mysql_payload(bytes)?;
    let (kind, rest) = payload.split_first()?;
    match *kind {
        MYSQL_PROTOCOL => {
            let end = rest.iter().position(|byte| *byte == 0)?;
            let version = std::str::from_utf8(rest.get(..end)?).ok()?;
            let valid = end <= MAX_VERSION_BYTES
                && version.starts_with(|ch: char| ch.is_ascii_digit())
                && version.chars().all(|ch| (' '..='~').contains(&ch));
            valid.then(|| Greeting {
                access: Access::LoginRequired,
                ..Greeting::new("mysql", version)
            })
        }
        MYSQL_ERROR => {
            let message = text_of(rest.get(2..)?);
            (message.contains("MySQL") || message.contains("MariaDB")).then(|| Greeting {
                access: Access::Refused,
                ..Greeting::new("mysql", "")
            })
        }
        _ => None,
    }
}

fn mysqlx(bytes: &[u8]) -> bool {
    bytes
        .first_chunk::<4>()
        .is_some_and(|size| (1..=64).contains(&u32::from_le_bytes(*size)))
        && bytes.get(4) == Some(&MYSQLX_NOTICE)
}

fn activemq(bytes: &[u8]) -> Option<Greeting> {
    if bytes.get(4) != Some(&1) || bytes.get(5..13)? != b"ActiveMQ" {
        return None;
    }
    let name = b"ProviderVersion\x09";
    let version = bytes
        .windows(name.len())
        .position(|window| window == name)
        .and_then(|index| bytes.get(index.checked_add(name.len())?..))
        .and_then(|rest| {
            let size = usize::from(u16::from_be_bytes(*rest.first_chunk::<2>()?));
            rest.get(2..size.checked_add(2)?)
        })
        .map(text_of)
        .filter(|version| version.len() <= MAX_VERSION_BYTES)
        .unwrap_or_default();
    Some(Greeting::new(
        "activemq",
        format!("ActiveMQ {version}").trim_end(),
    ))
}

fn reply_code(line: &str) -> Option<&str> {
    let (code, rest) = line.split_at_checked(3)?;
    (code.bytes().all(|byte| byte.is_ascii_digit())
        && (rest.is_empty() || rest.starts_with([' ', '-'])))
    .then_some(code)
}

fn reply_service(text: &str, code: &str, port: u16) -> &'static str {
    let upper = text.to_ascii_uppercase();
    if upper.contains("VMWARE AUTHENTICATION") {
        "vmware-auth"
    } else if upper.contains("SMTP") {
        "smtp"
    } else if upper.contains("FTP") {
        "ftp"
    } else if upper.contains("NNTP") || NNTP_PORTS.contains(&port) && code.starts_with("20") {
        "nntp"
    } else if FTP_PORTS.contains(&port) {
        "ftp"
    } else if SMTP_PORTS.contains(&port) {
        "smtp"
    } else {
        UNKNOWN
    }
}

fn refuses_vnc(rest: &[u8]) -> bool {
    rest.starts_with(&[0, 0, 0, 0])
}

fn without_capabilities(line: &str) -> String {
    let Some((before, rest)) = line.split_once("[CAPABILITY ") else {
        return line.to_owned();
    };
    let after = rest.split_once(']').map_or("", |(_, after)| after);
    format!("{} {}", before.trim_end(), after.trim_start())
        .trim_end()
        .to_owned()
}

pub fn read(bytes: &[u8], port: u16) -> Option<Greeting> {
    if bytes.is_empty() {
        return None;
    }
    if bytes.first() == Some(&TELNET_COMMAND)
        && bytes
            .get(1)
            .is_some_and(|byte| (0xfa..=0xfe).contains(byte))
    {
        return Some(Greeting::new("telnet", ""));
    }
    if let Some(greeting) = mysql(bytes).or_else(|| activemq(bytes)) {
        return Some(greeting);
    }
    if mysqlx(bytes) {
        return Some(Greeting::new("mysqlx", ""));
    }
    let text = text_of(bytes.get(..MAX_TEXT_BYTES).unwrap_or(bytes));
    if let Some(line) = text
        .lines()
        .take(MAX_LINES)
        .find(|line| line.starts_with("SSH-"))
    {
        return Some(Greeting::new("ssh", line.trim_end()));
    }
    let shown: Vec<&str> = text.lines().take(MAX_LINES).map(str::trim_end).collect();
    let shown = shown.join("\n");
    let first = shown.lines().next().unwrap_or_default();
    let service = if first.starts_with("HTTP/1.") {
        WEB
    } else if first.starts_with("RFB 00") {
        "vnc"
    } else if first.starts_with("@RSYNCD:") {
        "rsync"
    } else if first.starts_with("+OK") {
        "pop3"
    } else if ["* OK", "* PREAUTH", "* BYE"]
        .iter()
        .any(|mark| first.starts_with(mark))
    {
        "imap"
    } else if first.starts_with("\"IMPLEMENTATION\"") {
        "sieve"
    } else if let Some(code) = reply_code(first) {
        reply_service(&shown, code, port)
    } else {
        UNKNOWN
    };
    let access = if service == "vnc" && bytes.get(VNC_VERSION_BYTES..).is_some_and(refuses_vnc) {
        Access::LoginRequired
    } else {
        Access::Unstated
    };
    let shown = match service {
        "imap" => without_capabilities(first),
        "sieve" | "vnc" => first.to_owned(),
        _ => shown,
    };
    Some(Greeting {
        access,
        ..Greeting::new(service, &shown)
    })
}

pub fn is_complete(bytes: &[u8]) -> bool {
    if let Some((size, payload)) = mysql_payload(bytes) {
        return payload.len() >= size;
    }
    if !bytes.ends_with(b"\n") {
        return bytes
            .strip_prefix(b"SSH-")
            .is_some_and(|rest| rest.contains(&b'\n'));
    }
    let text = text_of(bytes);
    let last = text.lines().next_back().unwrap_or_default();
    let continues = reply_code(last).is_some() && last.get(3..4) == Some("-");
    let starts_reply = reply_code(text.lines().next().unwrap_or_default()).is_some();
    !(continues || starts_reply && reply_code(last).is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mysql_packet(payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![u8::try_from(payload.len()).unwrap(), 0, 0, 0];
        packet.extend_from_slice(payload);
        packet
    }

    fn service(bytes: &[u8], port: u16) -> &'static str {
        read(bytes, port).unwrap().service
    }

    #[test]
    fn services_are_named_by_what_they_say_not_by_their_port() {
        for (bytes, port, expected) in [
            (
                &b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"[..],
                443,
                "ssh",
            ),
            (b"Welcome\r\nSSH-2.0-dropbear_2022.83\r\n", 22, "ssh"),
            (b"220 (vsFTPd 3.0.5)\r\n", 21, "ftp"),
            (b"220 Welcome\r\n", 21, "ftp"),
            (b"220 Welcome\r\n", 25, "smtp"),
            (b"220 Welcome\r\n", 9999, "unknown"),
            (b"220 mail.test ESMTP Postfix\r\n", 2222, "smtp"),
            (b"554 5.7.1 blocked\r\n", 25, "smtp"),
            (b"200 news.test ready\r\n", 119, "nntp"),
            (
                b"220 VMware Authentication Daemon Version 1.10\r\n",
                902,
                "vmware-auth",
            ),
            (b"+OK Dovecot (Ubuntu) ready.\r\n", 110, "pop3"),
            (b"* OK [CAPABILITY IMAP4rev1] ready.\r\n", 143, "imap"),
            (
                b"\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n",
                4190,
                "sieve",
            ),
            (b"RFB 003.008\n", 5900, "vnc"),
            (b"@RSYNCD: 31.0\n", 873, "rsync"),
            (b"HTTP/1.1 400 Bad Request\r\n", 6379, "http"),
            (b"\xff\xfd\x18\xff\xfd\x20", 23, "telnet"),
            (b"\x05\x00\x00\x00\x0b\x08\x05\x1a\x00", 33060, "mysqlx"),
            (b"hello\n", 22, "unknown"),
        ] {
            assert_eq!(service(bytes, port), expected, "{bytes:?}");
        }
        assert!(read(b"", 22).is_none());
    }

    #[test]
    fn ssh_greetings_keep_one_line_and_show_the_old_protocol() {
        let greeting = read(
            b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n\x00\x00\x04\x5c",
            22,
        );
        let greeting = greeting.unwrap();
        assert_eq!(greeting.text, "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3");
        assert!(!greeting.offers_old_ssh_protocol());
        for old in [&b"SSH-1.99-Cisco-1.25\n"[..], b"SSH-1.5-1.2.27\n"] {
            assert!(read(old, 22).unwrap().offers_old_ssh_protocol());
        }
    }

    #[test]
    fn long_greetings_are_cut() {
        let flood = vec![b'A'; 4_096];
        assert_eq!(read(&flood, 22).unwrap().text.len(), MAX_TEXT_BYTES);
        let mut lines = b"220-x\r\n".repeat(100);
        lines.extend_from_slice(b"220 end\r\n");
        assert_eq!(read(&lines, 21).unwrap().text.lines().count(), MAX_LINES);
    }

    #[test]
    fn imap_greetings_leave_out_the_capability_list() {
        for (line, expected) in [
            (
                "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] Dovecot (Ubuntu) ready.",
                "* OK Dovecot (Ubuntu) ready.",
            ),
            ("* OK [CAPABILITY IMAP4rev1", "* OK"),
            ("* OK ready", "* OK ready"),
        ] {
            let greeting = read(format!("{line}\r\n").as_bytes(), 143).unwrap();
            assert_eq!(greeting.text, expected);
        }
    }

    #[test]
    fn a_vnc_server_that_turns_us_away_is_not_asked_again() {
        let greeting = read(b"RFB 003.008\n", 5900).unwrap();
        assert_eq!(greeting.follow_up(), Some(Question::Vnc));
        let refusal = b"RFB 003.003\n\x00\x00\x00\x00\x00\x00\x00\x1aToo many security failures";
        let greeting = read(refusal, 5900).unwrap();
        assert_eq!(greeting.text, "RFB 003.003");
        assert_eq!(greeting.access, Access::LoginRequired);
        assert_eq!(greeting.follow_up(), None);
        assert_eq!(read(b"220 ready\r\n", 21).unwrap().follow_up(), None);
    }

    #[test]
    fn mysql_handshakes_give_the_version_and_errors_stay_private() {
        let packet = mysql_packet(b"\x0a8.0.36-0ubuntu0.22.04.1\x00\x08\x00\x00\x00abcdefgh");
        let greeting = read(&packet, 3306).unwrap();
        assert_eq!(greeting.service, "mysql");
        assert_eq!(greeting.text, "8.0.36-0ubuntu0.22.04.1");
        assert_eq!(greeting.access, Access::LoginRequired);
        assert!(is_complete(&packet));
        assert!(!is_complete(&packet[..20]));
        let packet = mysql_packet(
            b"\xff\x6a\x04Host '203.0.113.7' is not allowed to connect to this MySQL server",
        );
        let greeting = read(&packet, 3306).unwrap();
        assert_eq!(
            (greeting.text.as_str(), greeting.access),
            ("", Access::Refused)
        );
        let packet = mysql_packet(b"\x0a8.0\x1b[31m\x00rest");
        assert_ne!(read(&packet, 3306).unwrap().service, "mysql");
    }

    #[test]
    fn activemq_states_its_version_in_the_first_frame() {
        let mut frame = b"\x00\x00\x01\x00\x01ActiveMQ\x00\x00\x00\x0c\x01".to_vec();
        frame.extend_from_slice(b"\x00\x0fProviderVersion\x09\x00\x065.15.8\x00\x04rest");
        let greeting = read(&frame, 61616).unwrap();
        assert_eq!(
            (greeting.service, greeting.text.as_str()),
            ("activemq", "ActiveMQ 5.15.8")
        );
        frame.truncate(20);
        assert_eq!(read(&frame, 61616).unwrap().text, "ActiveMQ");
    }

    #[test]
    fn reading_stops_when_the_greeting_is_whole() {
        for whole in [
            &b"220 ready\r\n"[..],
            b"220-one\r\n220-two\r\n220 three\r\n",
            b"SSH-2.0-x\r\n\x00\x00",
            b"+OK\r\n",
            b"RFB 003.008\n",
        ] {
            assert!(is_complete(whole), "{whole:?}");
        }
        for partial in [
            &b""[..],
            b"220 rea",
            b"220-one\r\n",
            b"220-one\r\n two\r\n",
            b"SSH-2.0-x",
            b"\xff\xfd\x18",
        ] {
            assert!(!is_complete(partial), "{partial:?}");
        }
    }
}
