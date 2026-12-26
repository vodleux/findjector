use super::greeting::{Access, Greeting, text_of};

const REDIS_REQUEST: &[u8] = b"INFO server\r\n";
const REDIS_FIELDS: [&str; 4] = [
    "redis_version:",
    "valkey_version:",
    "dragonfly_version:",
    "server_name:",
];
const MEMCACHED_REQUEST: &[u8] = b"version\r\n";
const ZOOKEEPER_REQUEST: &[u8] = b"srvr";
const POSTGRES_REQUEST: &[u8] = &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
const AMQP_REQUEST: &[u8] = b"AMQP\x00\x00\x09\x01";
const RDP_REQUEST: &[u8] = &[3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0];
const MSSQL_REQUEST: &[u8] = &[
    0x12, 1, 0, 26, 0, 0, 1, 0, 0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 0, 0, 0, 0, 0, 0, 2,
];
const MONGODB_REQUEST: &[u8] =
    b"\x38\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xdd\x07\x00\x00\x00\x00\x00\x00\x00\
\x23\x00\x00\x00\x10buildInfo\x00\x01\x00\x00\x00\x02$db\x00\x06\x00\x00\x00admin\x00\x00";
const SMB_SIGNATURE: &[u8] = b"\xfeSMB";
const OLD_SMB_SIGNATURE: &[u8] = b"\xffSMB";
const SMB_REQUEST: &[u8] =
    b"\x00\x00\x00\x68\xfeSMB\x40\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\
\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
\x24\x00\x02\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x02\x10\x02";
const VNC_REQUEST: &[u8] = b"RFB 003.008\n";
const VNC_NO_LOGIN: u8 = 1;
const MAX_SECURITY_TYPES: usize = 64;
const MAX_VERSION_CHARS: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    Redis,
    Memcached,
    Zookeeper,
    Postgres,
    Mongodb,
    Mssql,
    Amqp,
    Rdp,
    Smb,
    Vnc,
}

pub const QUIET_SERVICES: [Question; 8] = [
    Question::Redis,
    Question::Postgres,
    Question::Mongodb,
    Question::Rdp,
    Question::Mssql,
    Question::Memcached,
    Question::Amqp,
    Question::Zookeeper,
];

impl Question {
    pub fn request(self) -> &'static [u8] {
        match self {
            Self::Redis => REDIS_REQUEST,
            Self::Memcached => MEMCACHED_REQUEST,
            Self::Zookeeper => ZOOKEEPER_REQUEST,
            Self::Postgres => POSTGRES_REQUEST,
            Self::Mongodb => MONGODB_REQUEST,
            Self::Mssql => MSSQL_REQUEST,
            Self::Amqp => AMQP_REQUEST,
            Self::Rdp => RDP_REQUEST,
            Self::Smb => SMB_REQUEST,
            Self::Vnc => VNC_REQUEST,
        }
    }

    pub fn interpret(self, reply: &[u8]) -> Option<Greeting> {
        if reply == self.request() {
            return None;
        }
        match self {
            Self::Redis => redis(reply),
            Self::Memcached => memcached(reply),
            Self::Zookeeper => zookeeper(reply),
            Self::Postgres => postgres(reply),
            Self::Mongodb => mongodb(reply),
            Self::Mssql => mssql(reply),
            Self::Amqp => amqp(reply),
            Self::Rdp => rdp(reply),
            Self::Smb => smb(reply),
            Self::Vnc => vnc(reply),
        }
    }
}

fn greeting(service: &'static str, text: &str, access: Access) -> Greeting {
    Greeting {
        service,
        text: text.to_owned(),
        access,
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len().max(1))
        .position(|window| window == needle)
}

fn plain_version(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let valid = !text.is_empty()
        && text.len() <= MAX_VERSION_CHARS
        && text.starts_with(|ch: char| ch.is_ascii_digit())
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '+' | '~' | '_'));
    valid.then(|| text.to_owned())
}

fn redis(reply: &[u8]) -> Option<Greeting> {
    let text = text_of(reply);
    if text.starts_with("-NOAUTH") {
        return Some(greeting("redis", "", Access::LoginRequired));
    }
    if text.starts_with("-DENIED") {
        return Some(greeting("redis", "", Access::Refused));
    }
    if !text.starts_with('$') {
        return None;
    }
    let mut shown: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| REDIS_FIELDS.iter().any(|name| line.starts_with(name)))
        .collect();
    if text
        .lines()
        .any(|line| line.starts_with("executable:") && line.trim_end().ends_with("/keydb-server"))
    {
        shown.push("server_name:keydb");
    }
    (!shown.is_empty()).then(|| greeting("redis", &shown.join(" "), Access::Open))
}

fn memcached(reply: &[u8]) -> Option<Greeting> {
    let text = text_of(reply);
    let line = text.lines().next().unwrap_or_default().trim();
    if line.starts_with("VERSION ") {
        return Some(greeting("memcached", line, Access::Open));
    }
    line.contains("unauthenticated")
        .then(|| greeting("memcached", "", Access::LoginRequired))
}

fn zookeeper(reply: &[u8]) -> Option<Greeting> {
    let text = text_of(reply);
    let line = text.lines().next().unwrap_or_default().trim();
    if line.starts_with("Zookeeper version: ") {
        return Some(greeting("zookeeper", line, Access::Open));
    }
    (line.starts_with("srvr is not executed")
        || line.starts_with("This ZooKeeper instance is not currently serving"))
    .then(|| greeting("zookeeper", "", Access::Refused))
}

fn postgres(reply: &[u8]) -> Option<Greeting> {
    matches!(reply, [b'S' | b'N']).then(|| greeting("postgresql", "", Access::Unstated))
}

fn mongodb(reply: &[u8]) -> Option<Greeting> {
    if reply.get(8..16)? != [1, 0, 0, 0, 0xdd, 7, 0, 0] {
        return None;
    }
    let version = find(reply, b"\x02version\x00")
        .and_then(|index| reply.get(index.checked_add(9)?..))
        .and_then(|rest| {
            let size = rest.first_chunk::<4>()?;
            let end = usize::try_from(u32::from_le_bytes(*size))
                .ok()?
                .checked_add(3)?;
            plain_version(rest.get(4..end)?)
        });
    Some(greeting(
        "mongodb",
        &version.unwrap_or_default(),
        Access::Unstated,
    ))
}

fn mssql(reply: &[u8]) -> Option<Greeting> {
    if reply.first() != Some(&4) {
        return None;
    }
    let body = reply.get(8..)?;
    let [0, high, low, size_high, size_low, ..] = body else {
        return None;
    };
    let offset = usize::from(u16::from_be_bytes([*high, *low]));
    let size = usize::from(u16::from_be_bytes([*size_high, *size_low]));
    if size < 4 {
        return None;
    }
    let [major, minor, build_high, build_low, ..] = body.get(offset..)? else {
        return None;
    };
    let build = u16::from_be_bytes([*build_high, *build_low]);
    Some(greeting(
        "mssql",
        &format!("{major}.{minor}.{build}"),
        Access::Unstated,
    ))
}

fn amqp_property(reply: &[u8], name: &str) -> Option<String> {
    let mut key = vec![u8::try_from(name.len()).ok()?];
    key.extend_from_slice(name.as_bytes());
    key.push(b'S');
    let rest = reply.get(find(reply, &key)?.checked_add(key.len())?..)?;
    let size = usize::try_from(u32::from_be_bytes(*rest.first_chunk::<4>()?)).ok()?;
    let value = rest.get(4..size.checked_add(4)?)?;
    (size <= MAX_VERSION_CHARS).then(|| text_of(value))
}

fn amqp(reply: &[u8]) -> Option<Greeting> {
    if reply.starts_with(b"AMQP") {
        return Some(greeting("amqp", "", Access::Unstated));
    }
    if reply.first_chunk::<3>()? != &[1, 0, 0] || reply.get(7..11)? != [0, 10, 0, 10] {
        return None;
    }
    let shown: Vec<String> = ["product", "version"]
        .iter()
        .filter_map(|name| amqp_property(reply, name))
        .collect();
    Some(greeting("amqp", &shown.join(" "), Access::LoginRequired))
}

fn rdp(reply: &[u8]) -> Option<Greeting> {
    (reply.starts_with(&[3, 0]) && reply.get(5) == Some(&0xd0))
        .then(|| greeting("rdp", "", Access::LoginRequired))
}

fn smb(reply: &[u8]) -> Option<Greeting> {
    let signature = reply.get(4..8)?;
    (signature == SMB_SIGNATURE || signature == OLD_SMB_SIGNATURE)
        .then(|| greeting("smb", "", Access::Unstated))
}

fn vnc(reply: &[u8]) -> Option<Greeting> {
    let (count, types) = reply.split_first()?;
    let count = usize::from(*count);
    if count == 0 {
        return Some(greeting("vnc", "", Access::LoginRequired));
    }
    if count > MAX_SECURITY_TYPES {
        return None;
    }
    let access = if types.get(..count)?.contains(&VNC_NO_LOGIN) {
        Access::Open
    } else {
        Access::LoginRequired
    };
    Some(greeting("vnc", "", access))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Question; 10] = [
        Question::Redis,
        Question::Memcached,
        Question::Zookeeper,
        Question::Postgres,
        Question::Mongodb,
        Question::Mssql,
        Question::Amqp,
        Question::Rdp,
        Question::Smb,
        Question::Vnc,
    ];

    fn answer(question: Question, reply: &[u8]) -> Option<(String, Access)> {
        question
            .interpret(reply)
            .map(|greeting| (greeting.text, greeting.access))
    }

    #[test]
    fn length_fields_match_the_requests_that_carry_them() {
        let mongodb = Question::Mongodb.request();
        assert_eq!(
            usize::try_from(u32::from_le_bytes(*mongodb.first_chunk::<4>().unwrap())).unwrap(),
            mongodb.len()
        );
        assert_eq!(usize::from(mongodb[21]), mongodb.len() - 21);
        let smb = Question::Smb.request();
        assert_eq!(usize::from(smb[3]), smb.len() - 4);
        let mssql = Question::Mssql.request();
        assert_eq!(usize::from(mssql[3]), mssql.len());
        let rdp = Question::Rdp.request();
        assert_eq!(usize::from(rdp[3]), rdp.len());
        let postgres = Question::Postgres.request();
        assert_eq!(usize::from(postgres[3]), postgres.len());
    }

    #[test]
    fn redis_and_its_forks_state_version_and_access() {
        let reply = b"$120\r\n# Server\r\nredis_version:7.0.15\r\nredis_git_sha1:0\r\nos:Linux x\r\nrun_id:abc\r\n\r\n";
        assert_eq!(
            answer(Question::Redis, reply),
            Some(("redis_version:7.0.15".to_owned(), Access::Open))
        );
        let valkey = b"$90\r\n# Server\r\nredis_version:7.2.4\r\nserver_name:valkey\r\nvalkey_version:8.0.1\r\n";
        assert_eq!(
            answer(Question::Redis, valkey).unwrap().0,
            "redis_version:7.2.4 server_name:valkey valkey_version:8.0.1"
        );
        let keydb = b"$90\r\nredis_version:6.3.4\r\nexecutable:/usr/bin/keydb-server\r\n";
        assert_eq!(
            answer(Question::Redis, keydb).unwrap().0,
            "redis_version:6.3.4 server_name:keydb"
        );
        assert_eq!(
            answer(Question::Redis, b"-NOAUTH Authentication required.\r\n"),
            Some((String::new(), Access::LoginRequired))
        );
        assert_eq!(
            answer(
                Question::Redis,
                b"-DENIED Redis is running in protected mode"
            ),
            Some((String::new(), Access::Refused))
        );
        assert_eq!(answer(Question::Redis, b"$-1\r\n"), None);
        assert_eq!(
            answer(Question::Redis, b"HTTP/1.1 400 Bad Request\r\n"),
            None
        );
    }

    #[test]
    fn text_services_answer_with_a_version_line() {
        assert_eq!(
            answer(Question::Memcached, b"VERSION 1.6.24\r\n"),
            Some(("VERSION 1.6.24".to_owned(), Access::Open))
        );
        assert_eq!(answer(Question::Memcached, b"ERROR\r\n"), None);
        let reply =
            b"Zookeeper version: 3.8.0-5a02, built on 2022-02-25\nLatency min/avg/max: 0/0/0\n";
        assert_eq!(
            answer(Question::Zookeeper, reply),
            Some((
                "Zookeeper version: 3.8.0-5a02, built on 2022-02-25".to_owned(),
                Access::Open
            ))
        );
        assert_eq!(
            answer(
                Question::Zookeeper,
                b"srvr is not executed because it is not in the whitelist.\n"
            ),
            Some((String::new(), Access::Refused))
        );
    }

    #[test]
    fn binary_replies_are_read_field_by_field() {
        assert!(answer(Question::Postgres, b"S").is_some());
        assert!(answer(Question::Postgres, b"N").is_some());
        assert!(answer(Question::Postgres, b"SSH-2.0-x\r\n").is_none());
        let mut mongodb = vec![0_u8; 8];
        mongodb.extend_from_slice(&[1, 0, 0, 0, 0xdd, 7, 0, 0, 0, 0, 0, 0, 0]);
        mongodb.extend_from_slice(b"\x40\x00\x00\x00\x02version\x00\x06\x00\x00\x007.0.5\x00");
        assert_eq!(
            answer(Question::Mongodb, &mongodb),
            Some(("7.0.5".to_owned(), Access::Unstated))
        );
        let mssql = [
            4, 1, 0, 43, 0, 0, 1, 0, 0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 15, 0, 16, 57, 0, 0, 2,
        ];
        assert_eq!(
            answer(Question::Mssql, &mssql),
            Some(("15.0.4153".to_owned(), Access::Unstated))
        );
        let mut amqp = vec![1, 0, 0, 0, 0, 1, 0, 0, 10, 0, 10, 0, 9];
        amqp.extend_from_slice(
            b"\x07productS\x00\x00\x00\x08RabbitMQ\x07versionS\x00\x00\x00\x063.12.1",
        );
        assert_eq!(
            answer(Question::Amqp, &amqp),
            Some(("RabbitMQ 3.12.1".to_owned(), Access::LoginRequired))
        );
        assert!(answer(Question::Rdp, &[3, 0, 0, 19, 14, 0xd0, 0, 0]).is_some());
        assert!(answer(Question::Rdp, b"\x03\x00\x00\x0b\x06\x80").is_none());
        assert!(answer(Question::Smb, b"\x00\x00\x00\x40\xfeSMB\x40").is_some());
        assert!(answer(Question::Smb, b"HTTP/1.1 400").is_none());
    }

    #[test]
    fn vnc_states_whether_it_wants_a_password() {
        assert_eq!(answer(Question::Vnc, &[2, 2, 1]).unwrap().1, Access::Open);
        assert_eq!(
            answer(Question::Vnc, &[1, 2]).unwrap().1,
            Access::LoginRequired
        );
        assert_eq!(
            answer(Question::Vnc, &[0]).unwrap().1,
            Access::LoginRequired
        );
        assert!(answer(Question::Vnc, &[4, 1]).is_none());
        assert!(answer(Question::Vnc, &[255, 1]).is_none());
    }

    #[test]
    fn broken_replies_never_name_a_service_or_panic() {
        for question in ALL {
            assert!(question.interpret(b"").is_none(), "{question:?}");
            for length in 1..40 {
                let _ = question.interpret(&vec![0xff; length]);
                let _ = question.interpret(&vec![0; length]);
            }
            for cut in 0..question.request().len() {
                let _ = question.interpret(&question.request()[..cut]);
            }
        }
        let mut huge = vec![0_u8; 8];
        huge.extend_from_slice(&[1, 0, 0, 0, 0xdd, 7, 0, 0]);
        huge.extend_from_slice(b"\x02version\x00\xff\xff\xff\xff7");
        assert_eq!(answer(Question::Mongodb, &huge).unwrap().0, "");
        let mut amqp = vec![1, 0, 0, 0, 0, 1, 0, 0, 10, 0, 10];
        amqp.extend_from_slice(b"\x07versionS\xff\xff\xff\xff3");
        assert_eq!(answer(Question::Amqp, &amqp).unwrap().0, "");
    }
}
