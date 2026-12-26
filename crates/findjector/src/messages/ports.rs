use crate::report::model::{AddressReport, ServiceReport};
use crate::sanitize::SafeText;

use super::counted;

pub const CLI_SCAN_PORTS: &str = "Ports to check instead of the built-in list of common ones, for example 22,80,8000-8100, or all for every port from 1 to 65535";
pub const CLI_SCAN_PORT_RATE: &str = "Max new connections per second to one address during the port check (default: 10 times --rate)";
pub const CLI_SCAN_NO_PORTS: &str = "Skip the port check";
pub const PORT_LIST_FORMAT: &str =
    "expected port numbers and ranges from 1 to 65535, separated by commas, or \"all\" on its own";
pub const PORT_SKIP_NO_ROUTE: &str = "this machine has no route to it";
pub const PORT_CERTIFICATE_UNTRUSTED: &str =
    "certificate not trusted; add --insecure to scan this site";
pub const PORT_TLS_FAILED: &str = "wants TLS, but no TLS connection was possible";
pub const PORT_TELNET: &str = "Telnet is reachable; it sends logins unencrypted";
pub const PORT_OLD_SSH: &str = "SSH offers the broken protocol version 1";
pub const GREETING_BACKPORT_NOTE: &str =
    "the greeting does not show whether a distribution has backported fixes";
pub const EVIDENCE_SERVICE_ANSWERED: &str = "the service answered in its own protocol";

pub fn port_list_invalid(part: &str) -> String {
    format!("{part:?} is not a port or a range of ports; {PORT_LIST_FORMAT}")
}

pub fn port_endpoint(service: &str, host: &str, port: u16) -> String {
    let scheme = if service == "unknown" { "tcp" } else { service };
    format!("{scheme}://{host}:{port}")
}

pub fn port_stage(ports: usize, addresses: usize, least_seconds: u64) -> String {
    let scope = format!(
        "{} on {}",
        counted(ports, "port"),
        counted_addresses(addresses)
    );
    match least_seconds / 60 {
        0 => scope,
        1 => format!("{scope}, at least 1 minute"),
        minutes => format!("{scope}, at least {minutes} minutes"),
    }
}

pub fn live_ports(checked: &str, total: &str) -> String {
    format!("{checked}/{total} ports")
}

pub fn counted_addresses(count: usize) -> String {
    if count == 1 {
        "1 address".to_owned()
    } else {
        format!("{count} addresses")
    }
}

pub fn ports_finished(checked: usize, open: usize) -> String {
    format!("{} checked · {open} open", counted(checked, "port"))
}

pub fn ports_failed(count: usize, address: &str) -> String {
    format!(
        "{} on {address} could not be checked because this machine ran out of sockets; lower --port-rate",
        counted(count, "port")
    )
}

pub fn ports_not_asked(count: usize, address: &str) -> String {
    format!(
        "{address} has many silent open ports; {} were not asked what runs there",
        counted(count, "port")
    )
}

pub fn ports_unlisted(count: usize, address: &str) -> String {
    format!("{address} has too many open ports; {count} more are not listed")
}

pub fn port_answers_everywhere(address: &str) -> String {
    format!(
        "{address} accepts connections on every port, even random ones, so only services that really answered are listed"
    )
}

pub fn port_addresses_capped(left_out: usize, limit: usize) -> String {
    format!(
        "{} left out of the port check; the limit is {limit} (--max-hosts)",
        counted_addresses(left_out)
    )
}

pub fn port_sites_capped(address: &str, limit: usize) -> String {
    format!(
        "{address} serves more than {limit} further sites on other ports; the rest were not scanned"
    )
}

pub fn port_skip_edge(owner: &str) -> String {
    format!("belongs to {owner}, not to the target")
}

pub fn port_skip_alias(name: &str) -> String {
    format!(
        "only reached through an alias of {name}, which is outside the target; scan the address itself to include it"
    )
}

pub fn port_same_site(location: &str) -> String {
    format!("same site as {location}")
}

pub fn port_without_login(name: &str) -> String {
    format!("{name} answers without a login")
}

pub fn port_reachable(name: &str) -> String {
    format!("{name} is reachable from the network")
}

pub fn service_name(service: &str) -> &str {
    match service {
        "activemq" => "ActiveMQ",
        "amqp" => "AMQP message broker",
        "memcached" => "Memcached",
        "mongodb" => "MongoDB",
        "mssql" => "SQL Server",
        "mysql" => "MySQL or MariaDB",
        "postgresql" => "PostgreSQL",
        "rdp" => "Remote Desktop",
        "redis" => "Redis",
        "smb" => "SMB file sharing",
        "vnc" => "VNC",
        "zookeeper" => "ZooKeeper",
        other => other,
    }
}

pub const VIEW_PORTS: &str = "Open ports";
pub const VIEW_PORT: &str = "Port";
pub const VIEW_PORT_ANSWER: &str = "Answer";
pub const VIEW_METRIC_PORTS: &str = "Open ports";
pub const VIEW_NOT_CHECKED_ADDRESS: &str = "not checked";
pub const VIEW_NO_OPEN_PORTS: &str = "none open";
pub const VIEW_UNCONFIRMED_SERVICE: &str =
    "? = usual service of that port; it did not identify itself";
pub const REPORT_OPEN_PORTS: &str = "Open ports";
pub const REPORT_PORT: &str = "Port";
pub const REPORT_ANSWER: &str = "Answer";
pub const REPORT_ADDRESS: &str = "Address";
pub const REPORT_NAMES: &str = "Names";

pub fn view_service(service: &ServiceReport) -> String {
    let name = service.service.as_str();
    let encrypted = if service.encrypted && !name.ends_with('s') {
        "/tls"
    } else {
        ""
    };
    let doubt = if service.confirmed || name == "unknown" {
        ""
    } else {
        "?"
    };
    format!("{name}{encrypted}{doubt}")
}

pub fn view_answer(service: &ServiceReport) -> String {
    let sites = service.web.iter().map(SafeText::as_str);
    let texts: Vec<&str> = [&service.greeting, &service.remark]
        .into_iter()
        .flatten()
        .map(SafeText::as_str)
        .chain(sites)
        .collect();
    texts.join(" · ")
}

pub fn view_ports_caption(addresses: usize, open: usize, left_out: usize) -> String {
    let mut text = format!("{} checked · {open} open", counted_addresses(addresses));
    if left_out > 0 {
        text.push_str(&format!(" · {left_out} {VIEW_NOT_CHECKED_ADDRESS}"));
    }
    text
}

pub fn report_address(address: &AddressReport) -> String {
    if let Some(reason) = &address.skipped {
        return format!("{VIEW_NOT_CHECKED_ADDRESS}: {}", reason.as_str());
    }
    let mut text = format!(
        "{} checked: {} open, {} closed, {} without an answer",
        counted(address.ports_checked, "port"),
        address.services.len(),
        address.closed,
        address.unanswered
    );
    if address.answers_everywhere {
        text.push_str("; it accepts connections on every port");
    }
    text
}
