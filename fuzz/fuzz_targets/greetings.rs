#![no_main]

use std::sync::{Arc, OnceLock};

use findjector::fingerprint::Collector;
use findjector::fingerprint::rules::{self, RuleSet};
use findjector::intel::distro;
use findjector::ports::greeting;
use findjector::ports::list;
use findjector::ports::question::Question;
use findjector::sanitize::SafeText;
use libfuzzer_sys::fuzz_target;
use url::Url;

const QUESTIONS: [Question; 10] = [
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
const PORTS: [u16; 6] = [21, 22, 25, 119, 3306, 61616];

fn rule_set() -> Arc<RuleSet> {
    static RULES: OnceLock<Arc<RuleSet>> = OnceLock::new();
    Arc::clone(RULES.get_or_init(|| Arc::new(rules::load(&[]).expect("built-in rules"))))
}

fn check(service: &str, text: &str) {
    assert!(!SafeText::from_untrusted(text).as_str().contains('\u{1b}'));
    let location = Url::parse("tcp://127.0.0.1:1").expect("fixed address");
    let mut collector = Collector::new(rule_set());
    collector.observe_greeting(service, text, &location);
    for technology in collector.finish() {
        if let Some(version) = &technology.version {
            let _ = distro::identify(version.as_str(), &technology.signals);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = greeting::is_complete(data);
    for port in PORTS {
        if let Some(found) = greeting::read(data, port) {
            let _ = found.follow_up();
            let _ = found.offers_old_ssh_protocol();
            check(found.service, &found.text);
        }
    }
    for question in QUESTIONS {
        if let Some(found) = question.interpret(data) {
            check(found.service, &found.text);
        }
    }
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(ports) = list::parse(text)
    {
        assert_eq!(list::parse(&list::describe(&ports)).ok(), Some(ports));
    }
});
