use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;
use url::Url;

use crate::cancel::Cancel;
use crate::messages;
use crate::net::{HttpClient, HttpResponse};
use crate::report::model::{ContentRecord, ExposureFinding, Severity};
use crate::sanitize::SafeText;

const SAMPLE_BYTES: usize = 64 * 1024;
const RANGE_HEADER: (&str, &str) = ("Range", "bytes=0-65535");
const MAX_NAMES_SHOWN: usize = 5;

type Verifier = fn(&[u8], &str) -> Option<String>;

struct Check {
    id: &'static str,
    paths: &'static [&'static str],
    title: &'static str,
    severity: Severity,
    verify: Verifier,
}

fn text_of(body: &[u8]) -> String {
    let end = body.len().min(SAMPLE_BYTES);
    String::from_utf8_lossy(body.get(..end).unwrap_or_default()).into_owned()
}

fn looks_like_html(text: &str) -> bool {
    let head: String = text
        .chars()
        .take(512)
        .collect::<String>()
        .to_ascii_lowercase();
    head.contains("<html") || head.contains("<!doctype") || head.contains("<body")
}

fn regex(slot: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    slot.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

fn git_head(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    let trimmed = text.trim();
    if trimmed.starts_with("ref: refs/") && trimmed.len() < 200 && !trimmed.contains('<') {
        return Some(messages::evidence_git_head(trimmed));
    }
    let is_hash = trimmed.len() == 40 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit());
    is_hash.then(|| messages::EVIDENCE_GIT_DETACHED.to_owned())
}

fn git_config(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    (text.contains("[core]") && text.contains("repositoryformatversion") && !looks_like_html(&text))
        .then(|| messages::EVIDENCE_GIT_CONFIG.to_owned())
}

fn svn_database(body: &[u8], _: &str) -> Option<String> {
    body.starts_with(b"SQLite format 3\0")
        .then(|| messages::EVIDENCE_SVN_DATABASE.to_owned())
}

fn hg_requires(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    let known = ["revlogv1", "store", "fncache", "dotencode", "generaldelta"];
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    (!lines.is_empty()
        && lines.len() < 30
        && lines.iter().all(|line| {
            known.contains(line)
                || line
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
        })
        && lines.iter().any(|line| known.contains(line)))
    .then(|| messages::EVIDENCE_HG.to_owned())
}

fn env_file(body: &[u8], _: &str) -> Option<String> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    let pattern = regex(
        &PATTERN,
        r"(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=",
    )?;
    let text = text_of(body);
    if looks_like_html(&text) {
        return None;
    }
    let names: BTreeSet<String> = pattern
        .captures_iter(&text)
        .filter_map(|captures| captures.get(1).map(|found| found.as_str().to_owned()))
        .collect();
    (names.len() >= 2).then(|| {
        let shown: Vec<&str> = names
            .iter()
            .take(MAX_NAMES_SHOWN)
            .map(String::as_str)
            .collect();
        messages::evidence_env(names.len(), &shown.join(", "))
    })
}

fn ds_store(body: &[u8], _: &str) -> Option<String> {
    body.starts_with(&[0, 0, 0, 1, b'B', b'u', b'd', b'1'])
        .then(|| messages::EVIDENCE_DS_STORE.to_owned())
}

fn phpinfo(body: &[u8], _: &str) -> Option<String> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    let pattern = regex(
        &PATTERN,
        r"<h1 class=.p.>PHP Version ([0-9][0-9A-Za-z.+~-]{0,40})</h1>",
    )?;
    let text = text_of(body);
    if !text.contains("phpinfo()") {
        return None;
    }
    pattern
        .captures(&text)
        .and_then(|captures| captures.get(1))
        .map(|found| messages::evidence_phpinfo(found.as_str()))
}

fn server_status(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    if text.contains("Apache Server Status for") {
        return Some(messages::EVIDENCE_SERVER_STATUS.to_owned());
    }
    text.contains("Apache Server Information")
        .then(|| messages::EVIDENCE_SERVER_INFO.to_owned())
}

fn htpasswd(body: &[u8], _: &str) -> Option<String> {
    static PATTERN: OnceLock<Option<Regex>> = OnceLock::new();
    let pattern = regex(
        &PATTERN,
        r"(?m)^[^:\s<>]{1,64}:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$[56]\$|[./0-9A-Za-z]{13}$)",
    )?;
    let text = text_of(body);
    let count = pattern.find_iter(&text).count();
    (count > 0 && !looks_like_html(&text)).then(|| messages::evidence_htpasswd(count))
}

fn archive(body: &[u8], _: &str) -> Option<String> {
    if body.starts_with(b"PK\x03\x04") {
        return Some(messages::evidence_archive("ZIP"));
    }
    if body.starts_with(&[0x1f, 0x8b]) {
        return Some(messages::evidence_archive("gzip"));
    }
    if body.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some(messages::evidence_archive("7z"));
    }
    if body.starts_with(b"Rar!\x1a\x07") {
        return Some(messages::evidence_archive("RAR"));
    }
    None
}

fn sql_dump(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    if looks_like_html(&text) {
        return None;
    }
    let markers = [
        "-- MySQL dump",
        "-- MariaDB dump",
        "-- PostgreSQL database dump",
        "CREATE TABLE",
        "INSERT INTO",
    ];
    let found = markers
        .iter()
        .filter(|marker| text.contains(**marker))
        .count();
    (found >= 2).then(|| messages::EVIDENCE_SQL_DUMP.to_owned())
}

fn php_source(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    let has_php = text.trim_start().starts_with("<?php");
    let has_db =
        text.contains("DB_PASSWORD") || text.contains("DB_NAME") || text.contains("mysqli_connect");
    (has_php && has_db).then(|| messages::EVIDENCE_PHP_SOURCE.to_owned())
}

fn crossdomain(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    (text.contains("<cross-domain-policy") && text.contains("domain=\"*\""))
        .then(|| messages::EVIDENCE_CROSSDOMAIN.to_owned())
}

fn dotnet_diagnostics(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    if text.contains("Error Log for") && text.contains("ELMAH") {
        return Some(messages::EVIDENCE_ELMAH.to_owned());
    }
    (text.contains("Application Trace") && text.contains("Requests to this Application"))
        .then(|| messages::EVIDENCE_TRACE_AXD.to_owned())
}

fn actuator_env(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    (text.contains("\"propertySources\"") && text.contains("\"activeProfiles\""))
        .then(|| messages::EVIDENCE_ACTUATOR_ENV.to_owned())
}

fn actuator_index(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    (text.contains("\"_links\"") && text.contains("\"self\"") && text.contains("actuator"))
        .then(|| messages::EVIDENCE_ACTUATOR.to_owned())
}

fn pprof(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    text.contains("Types of profiles available")
        .then(|| messages::EVIDENCE_PPROF.to_owned())
}

fn api_description(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    let trimmed = text.trim_start();
    let is_json = trimmed.starts_with('{');
    (is_json
        && (text.contains("\"swagger\"") || text.contains("\"openapi\""))
        && text.contains("\"paths\""))
    .then(|| messages::EVIDENCE_API_DESCRIPTION.to_owned())
}

fn cloud_credentials(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    (text.contains("aws_access_key_id") && text.contains('[') && !looks_like_html(&text))
        .then(|| messages::EVIDENCE_AWS_CREDENTIALS.to_owned())
}

fn private_key(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    (text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----"))
        .then(|| messages::EVIDENCE_PRIVATE_KEY.to_owned())
}

fn registry_token(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    if looks_like_html(&text) {
        return None;
    }
    if text.contains("_authToken") {
        return Some(messages::EVIDENCE_NPM_TOKEN.to_owned());
    }
    (text.contains("\"auths\"") && text.trim_start().starts_with('{'))
        .then(|| messages::EVIDENCE_DOCKER_AUTH.to_owned())
}

fn web_config(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    (text.contains("<configuration") && text.contains("<system.web"))
        .then(|| messages::EVIDENCE_WEB_CONFIG.to_owned())
}

fn adminer(body: &[u8], _: &str) -> Option<String> {
    let text = text_of(body);
    (text.contains("<title>Login - Adminer</title>")
        || (text.contains("adminer.org") && text.contains("name=\"auth[driver]\"")))
    .then(|| messages::EVIDENCE_ADMINER.to_owned())
}

fn manifest(body: &[u8], path: &str) -> Option<String> {
    let text = text_of(body);
    if !text.trim_start().starts_with('{') {
        return None;
    }
    let has_dependencies = text.contains("\"dependencies\"") || text.contains("\"require\"");
    has_dependencies.then(|| messages::evidence_manifest(path))
}

fn json_text(body: &[u8], start: char) -> Option<String> {
    let text: String = text_of(body)
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    text.starts_with(start).then_some(text)
}

fn has_all(text: &str, marks: &[&str]) -> bool {
    marks.iter().all(|mark| text.contains(mark))
}

fn docker_api(body: &[u8], _: &str) -> Option<String> {
    let text = json_text(body, '{')?;
    has_all(&text, &["\"ApiVersion\":", "\"MinAPIVersion\":"])
        .then(|| messages::EVIDENCE_DOCKER_API.to_owned())
}

fn search_cluster(body: &[u8], _: &str) -> Option<String> {
    let text = json_text(body, '{')?;
    has_all(
        &text,
        &["\"cluster_name\":", "\"number_of_nodes\":", "\"status\":"],
    )
    .then(|| messages::EVIDENCE_SEARCH_CLUSTER.to_owned())
}

fn kubelet(body: &[u8], _: &str) -> Option<String> {
    let text = json_text(body, '{')?;
    has_all(&text, &["\"kind\":\"PodList\"", "\"items\":"])
        .then(|| messages::EVIDENCE_KUBELET.to_owned())
}

fn consul_agent(body: &[u8], _: &str) -> Option<String> {
    let text = json_text(body, '{')?;
    has_all(&text, &["\"Config\":", "\"Datacenter\":", "\"NodeName\":"])
        .then(|| messages::EVIDENCE_CONSUL.to_owned())
}

fn couchdb(body: &[u8], _: &str) -> Option<String> {
    let text = json_text(body, '[')?;
    ["\"_users\"", "\"_replicator\""]
        .iter()
        .any(|name| text.contains(name))
        .then(|| messages::EVIDENCE_COUCHDB.to_owned())
}

fn solr_admin(body: &[u8], _: &str) -> Option<String> {
    let text = json_text(body, '{')?;
    has_all(&text, &["\"solr-spec-version\":", "\"responseHeader\":"])
        .then(|| messages::EVIDENCE_SOLR.to_owned())
}

fn prometheus_config(body: &[u8], _: &str) -> Option<String> {
    let text = json_text(body, '{')?;
    has_all(&text, &["\"status\":\"success\"", "\"yaml\":\""])
        .then(|| messages::EVIDENCE_PROMETHEUS.to_owned())
}

fn jupyter(body: &[u8], _: &str) -> Option<String> {
    let text = json_text(body, '{')?;
    has_all(
        &text,
        &["\"type\":\"directory\"", "\"content\":", "\"writable\":"],
    )
    .then(|| messages::EVIDENCE_JUPYTER.to_owned())
}

const CHECKS: &[Check] = &[
    Check {
        id: "git-head",
        paths: &["/.git/HEAD"],
        title: messages::EXPOSURE_GIT,
        severity: Severity::High,
        verify: git_head,
    },
    Check {
        id: "git-config",
        paths: &["/.git/config"],
        title: messages::EXPOSURE_GIT,
        severity: Severity::High,
        verify: git_config,
    },
    Check {
        id: "svn",
        paths: &["/.svn/wc.db"],
        title: messages::EXPOSURE_SVN,
        severity: Severity::High,
        verify: svn_database,
    },
    Check {
        id: "mercurial",
        paths: &["/.hg/requires"],
        title: messages::EXPOSURE_HG,
        severity: Severity::High,
        verify: hg_requires,
    },
    Check {
        id: "env-file",
        paths: &["/.env", "/.env.local", "/.env.production", "/.env.backup"],
        title: messages::EXPOSURE_ENV,
        severity: Severity::High,
        verify: env_file,
    },
    Check {
        id: "ds-store",
        paths: &["/.DS_Store"],
        title: messages::EXPOSURE_DS_STORE,
        severity: Severity::Low,
        verify: ds_store,
    },
    Check {
        id: "phpinfo",
        paths: &["/phpinfo.php", "/info.php", "/php_info.php", "/test.php"],
        title: messages::EXPOSURE_PHPINFO,
        severity: Severity::Medium,
        verify: phpinfo,
    },
    Check {
        id: "server-status",
        paths: &["/server-status", "/server-info"],
        title: messages::EXPOSURE_SERVER_STATUS,
        severity: Severity::Medium,
        verify: server_status,
    },
    Check {
        id: "htpasswd",
        paths: &["/.htpasswd"],
        title: messages::EXPOSURE_HTPASSWD,
        severity: Severity::High,
        verify: htpasswd,
    },
    Check {
        id: "backup-archive",
        paths: &[
            "/backup.zip",
            "/backup.tar.gz",
            "/site.zip",
            "/www.zip",
            "/public_html.zip",
            "/html.zip",
            "/web.zip",
        ],
        title: messages::EXPOSURE_ARCHIVE,
        severity: Severity::High,
        verify: archive,
    },
    Check {
        id: "sql-dump",
        paths: &[
            "/dump.sql",
            "/db.sql",
            "/database.sql",
            "/backup.sql",
            "/data.sql",
        ],
        title: messages::EXPOSURE_SQL,
        severity: Severity::High,
        verify: sql_dump,
    },
    Check {
        id: "config-backup",
        paths: &[
            "/wp-config.php.bak",
            "/wp-config.php~",
            "/wp-config.php.save",
            "/wp-config.php.old",
            "/wp-config.bak",
            "/config.php.bak",
            "/config.php~",
            "/configuration.php.bak",
        ],
        title: messages::EXPOSURE_CONFIG_BACKUP,
        severity: Severity::High,
        verify: php_source,
    },
    Check {
        id: "crossdomain",
        paths: &["/crossdomain.xml"],
        title: messages::EXPOSURE_CROSSDOMAIN,
        severity: Severity::Low,
        verify: crossdomain,
    },
    Check {
        id: "dotnet-diagnostics",
        paths: &["/elmah.axd", "/trace.axd"],
        title: messages::EXPOSURE_DOTNET,
        severity: Severity::Medium,
        verify: dotnet_diagnostics,
    },
    Check {
        id: "actuator-env",
        paths: &["/actuator/env", "/env"],
        title: messages::EXPOSURE_ACTUATOR_ENV,
        severity: Severity::High,
        verify: actuator_env,
    },
    Check {
        id: "actuator",
        paths: &["/actuator"],
        title: messages::EXPOSURE_ACTUATOR,
        severity: Severity::Low,
        verify: actuator_index,
    },
    Check {
        id: "pprof",
        paths: &["/debug/pprof/"],
        title: messages::EXPOSURE_PPROF,
        severity: Severity::Medium,
        verify: pprof,
    },
    Check {
        id: "api-description",
        paths: &[
            "/swagger.json",
            "/openapi.json",
            "/v2/api-docs",
            "/v3/api-docs",
        ],
        title: messages::EXPOSURE_API_DESCRIPTION,
        severity: Severity::Info,
        verify: api_description,
    },
    Check {
        id: "cloud-credentials",
        paths: &["/.aws/credentials"],
        title: messages::EXPOSURE_AWS,
        severity: Severity::High,
        verify: cloud_credentials,
    },
    Check {
        id: "private-key",
        paths: &["/.ssh/id_rsa", "/id_rsa", "/server.key", "/privkey.pem"],
        title: messages::EXPOSURE_PRIVATE_KEY,
        severity: Severity::High,
        verify: private_key,
    },
    Check {
        id: "registry-token",
        paths: &["/.npmrc", "/.docker/config.json", "/.dockercfg"],
        title: messages::EXPOSURE_REGISTRY_TOKEN,
        severity: Severity::High,
        verify: registry_token,
    },
    Check {
        id: "web-config",
        paths: &["/web.config"],
        title: messages::EXPOSURE_WEB_CONFIG,
        severity: Severity::Medium,
        verify: web_config,
    },
    Check {
        id: "adminer",
        paths: &["/adminer.php"],
        title: messages::EXPOSURE_ADMINER,
        severity: Severity::Medium,
        verify: adminer,
    },
    Check {
        id: "dependency-manifest",
        paths: &[
            "/composer.json",
            "/composer.lock",
            "/package.json",
            "/package-lock.json",
        ],
        title: messages::EXPOSURE_MANIFEST,
        severity: Severity::Info,
        verify: manifest,
    },
    Check {
        id: "docker-api",
        paths: &["/version"],
        title: messages::EXPOSURE_DOCKER_API,
        severity: Severity::High,
        verify: docker_api,
    },
    Check {
        id: "search-cluster",
        paths: &["/_cluster/health"],
        title: messages::EXPOSURE_SEARCH_CLUSTER,
        severity: Severity::High,
        verify: search_cluster,
    },
    Check {
        id: "kubelet",
        paths: &["/pods"],
        title: messages::EXPOSURE_KUBELET,
        severity: Severity::High,
        verify: kubelet,
    },
    Check {
        id: "jupyter",
        paths: &["/api/contents"],
        title: messages::EXPOSURE_JUPYTER,
        severity: Severity::High,
        verify: jupyter,
    },
    Check {
        id: "couchdb",
        paths: &["/_all_dbs"],
        title: messages::EXPOSURE_COUCHDB,
        severity: Severity::High,
        verify: couchdb,
    },
    Check {
        id: "consul-agent",
        paths: &["/v1/agent/self"],
        title: messages::EXPOSURE_CONSUL,
        severity: Severity::Medium,
        verify: consul_agent,
    },
    Check {
        id: "solr-admin",
        paths: &["/solr/admin/info/system?wt=json"],
        title: messages::EXPOSURE_SOLR,
        severity: Severity::Medium,
        verify: solr_admin,
    },
    Check {
        id: "prometheus-config",
        paths: &["/api/v1/status/config"],
        title: messages::EXPOSURE_PROMETHEUS,
        severity: Severity::Medium,
        verify: prometheus_config,
    },
];

pub fn check_count() -> usize {
    CHECKS.iter().map(|check| check.paths.len()).sum()
}

pub fn verify(check_id: &str, path: &str, response: &HttpResponse) -> Option<String> {
    if !matches!(response.status, 200 | 206) || response.undecoded {
        return None;
    }
    let check = CHECKS.iter().find(|check| check.id == check_id)?;
    (check.verify)(&response.body, path)
}

pub async fn run(
    client: &HttpClient,
    origin: &Url,
    cancel: &Cancel,
) -> (Vec<ExposureFinding>, usize) {
    let mut findings = Vec::new();
    let mut requests = 0_usize;
    let mut confirmed: BTreeSet<&'static str> = BTreeSet::new();
    for check in CHECKS {
        for path in check.paths {
            if confirmed.contains(check.id) || cancel.is_cancelled() {
                break;
            }
            let Ok(url) = origin.join(path.trim_start_matches('/')) else {
                continue;
            };
            if !client.scope().contains_url(&url) {
                continue;
            }
            requests = requests.saturating_add(1);
            let Ok(response) = client.get_with_headers(&url, &[RANGE_HEADER]).await else {
                continue;
            };
            if let Some(evidence) = verify(check.id, path, &response) {
                confirmed.insert(check.id);
                findings.push(ExposureFinding {
                    check: check.id.to_owned(),
                    title: check.title.to_owned(),
                    severity: check.severity,
                    url: SafeText::from_url(&url),
                    status: response.status,
                    evidence: SafeText::from_untrusted(&evidence),
                });
            }
        }
    }
    (findings, requests)
}

pub fn from_content(records: &[ContentRecord]) -> Vec<ExposureFinding> {
    records
        .iter()
        .filter(|record| {
            record.status == 200
                && record
                    .title
                    .as_ref()
                    .is_some_and(|title| title.as_str().starts_with("Index of /"))
        })
        .map(|record| ExposureFinding {
            check: "directory-listing".to_owned(),
            title: messages::EXPOSURE_DIRECTORY_LISTING.to_owned(),
            severity: Severity::Low,
            url: record.url.clone(),
            status: record.status,
            evidence: SafeText::from_trusted(messages::EVIDENCE_DIRECTORY_LISTING),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Headers;
    use std::time::Duration;

    fn response(status: u16, body: &[u8]) -> HttpResponse {
        HttpResponse {
            url: Url::parse("http://example.test/x").unwrap(),
            status,
            headers: Headers::default(),
            body: body.to_vec(),
            truncated: false,
            undecoded: false,
            remote_address: None,
            certificate: None,
            elapsed: Duration::ZERO,
        }
    }

    const SOFT_404: &[u8] = b"<!DOCTYPE html><html><body><h1>Page not found</h1>ref: refs/heads/main [core] repositoryformatversion APP_KEY=1 DB_HOST=2 PK\x03\x04</body></html>";

    #[test]
    fn soft_404_pages_never_confirm_an_exposure() {
        for check in CHECKS {
            for path in check.paths {
                assert!(
                    verify(check.id, path, &response(200, SOFT_404)).is_none(),
                    "{} {path}",
                    check.id
                );
            }
        }
    }

    #[test]
    fn unrelated_json_never_confirms_an_open_api() {
        for body in [
            &b"{}"[..],
            b"[]",
            b"{\"version\":\"1.0\",\"status\":\"success\"}",
            b"[\"users\",\"orders\"]",
            b"{\"error\":\"Unauthorized\",\"kind\":\"Status\"}",
        ] {
            for check in CHECKS {
                for path in check.paths {
                    assert!(
                        verify(check.id, path, &response(200, body)).is_none(),
                        "{} {path}",
                        check.id
                    );
                }
            }
        }
    }

    #[test]
    fn error_statuses_never_confirm_an_exposure() {
        assert!(
            verify(
                "git-head",
                "/.git/HEAD",
                &response(404, b"ref: refs/heads/main\n")
            )
            .is_none()
        );
        assert!(
            verify(
                "git-head",
                "/.git/HEAD",
                &response(403, b"ref: refs/heads/main\n")
            )
            .is_none()
        );
    }

    #[test]
    fn real_artifacts_are_confirmed() {
        let cases: [(&str, &str, &[u8]); 20] = [
            ("docker-api", "/version", b"{\"Platform\":{\"Name\":\"\"},\"Version\":\"26.1\",\"ApiVersion\":\"1.45\",\"MinAPIVersion\":\"1.24\"}"),
            ("search-cluster", "/_cluster/health", b"{\"cluster_name\":\"docs\",\"status\":\"green\",\"timed_out\":false,\"number_of_nodes\":1}"),
            ("kubelet", "/pods", b"{\"kind\": \"PodList\", \"apiVersion\": \"v1\", \"items\": []}"),
            ("jupyter", "/api/contents", b"{\"name\": \"\", \"path\": \"\", \"writable\": true, \"content\": [], \"type\": \"directory\"}"),
            ("couchdb", "/_all_dbs", b"[\"_replicator\",\"_users\",\"shop\"]"),
            ("consul-agent", "/v1/agent/self", b"{\"Config\":{\"Datacenter\":\"dc1\",\"NodeName\":\"n1\"},\"Member\":{}}"),
            ("solr-admin", "/solr/admin/info/system?wt=json", b"{\"responseHeader\":{\"status\":0},\"lucene\":{\"solr-spec-version\":\"8.11.1\"}}"),
            ("prometheus-config", "/api/v1/status/config", b"{\"status\":\"success\",\"data\":{\"yaml\":\"global:\\n\"}}"),
            ("git-head", "/.git/HEAD", b"ref: refs/heads/main\n"),
            ("git-config", "/.git/config", b"[core]\n\trepositoryformatversion = 0\n"),
            ("env-file", "/.env", b"APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n"),
            ("ds-store", "/.DS_Store", b"\x00\x00\x00\x01Bud1\x00"),
            ("htpasswd", "/.htpasswd", b"admin:$apr1$abc$def\n"),
            ("backup-archive", "/backup.zip", b"PK\x03\x04rest"),
            ("sql-dump", "/dump.sql", b"-- MySQL dump 10.13\nCREATE TABLE `users` (id int);\n"),
            ("config-backup", "/wp-config.php.bak", b"<?php\ndefine('DB_NAME', 'wp');\n"),
            ("svn", "/.svn/wc.db", b"SQLite format 3\x00rest"),
            ("phpinfo", "/phpinfo.php", b"<html><title>PHP 8.1.2 - phpinfo()</title><h1 class=\"p\">PHP Version 8.1.2</h1></html>"),
            ("actuator-env", "/actuator/env", b"{\"activeProfiles\":[],\"propertySources\":[]}"),
            ("private-key", "/id_rsa", b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"),
        ];
        for (id, path, body) in cases {
            assert!(verify(id, path, &response(200, body)).is_some(), "{id}");
        }
    }

    #[test]
    fn evidence_never_contains_secret_values() {
        let evidence = verify(
            "env-file",
            "/.env",
            &response(200, b"DB_PASSWORD=hunter2\nAPI_SECRET=s3cr3t-value\n"),
        )
        .unwrap();
        assert!(!evidence.contains("hunter2"));
        assert!(!evidence.contains("s3cr3t"));
        assert!(evidence.contains("DB_PASSWORD"));
        let htpasswd = verify(
            "htpasswd",
            "/.htpasswd",
            &response(200, b"admin:$apr1$salt$hash\n"),
        )
        .unwrap();
        assert!(!htpasswd.contains("$apr1$salt$hash"));
    }

    #[test]
    fn directory_listings_are_taken_from_content_records() {
        let record = ContentRecord {
            url: SafeText::from_trusted("http://example.test/files/"),
            status: 200,
            kind: crate::report::model::ContentKind::Directory,
            length: 10,
            content_type: SafeText::from_trusted("text/html"),
            title: Some(SafeText::from_trusted("Index of /files")),
            redirect: None,
            sources: Vec::new(),
            reason: SafeText::from_trusted("x"),
            truncated: false,
            access: None,
        };
        assert_eq!(from_content(&[record]).len(), 1);
    }

    #[test]
    fn check_table_is_bounded() {
        assert!(check_count() < 80);
        let ids: BTreeSet<&str> = CHECKS.iter().map(|check| check.id).collect();
        assert_eq!(ids.len(), CHECKS.len());
    }
}
