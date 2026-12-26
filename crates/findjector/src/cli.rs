use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};

use crate::messages;

#[derive(Debug, Parser)]
#[command(
    name = "findjector",
    version,
    about = messages::CLI_ABOUT,
    override_usage = messages::CLI_USAGE,
    help_template = messages::CLI_HELP_TEMPLATE,
    disable_help_flag = true,
    disable_version_flag = true,
    disable_help_subcommand = true,
    subcommand_help_heading = messages::CLI_HEADING_COMMANDS,
    next_help_heading = messages::CLI_HEADING_OPTIONS
)]
pub struct Cli {
    #[arg(short = 'h', long = "help", action = ArgAction::Help, global = true, help = messages::CLI_HELP_FLAG, display_order = 100)]
    pub help: Option<bool>,

    #[arg(short = 'V', long = "version", action = ArgAction::Version, help = messages::CLI_VERSION_FLAG, display_order = 101)]
    pub version: Option<bool>,

    #[arg(short = 'q', long, global = true, help = messages::CLI_QUIET, display_order = 102)]
    pub quiet: bool,

    #[arg(long, global = true, value_name = "FILE", help = messages::CLI_CONFIG, display_order = 103)]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    #[command(
        about = messages::CLI_SCAN_ABOUT,
        override_usage = messages::CLI_SCAN_USAGE,
        help_template = messages::CLI_HELP_TEMPLATE,
        next_help_heading = messages::CLI_HEADING_OPTIONS
    )]
    Scan(Box<ScanArgs>),

    #[command(
        about = messages::CLI_UPDATE_ABOUT,
        override_usage = messages::CLI_UPDATE_USAGE,
        help_template = messages::CLI_HELP_TEMPLATE,
        next_help_heading = messages::CLI_HEADING_OPTIONS
    )]
    Update(UpdateArgs),

    #[command(
        about = messages::CLI_DIFF_ABOUT,
        override_usage = messages::CLI_DIFF_USAGE,
        help_template = messages::CLI_HELP_TEMPLATE,
        next_help_heading = messages::CLI_HEADING_OPTIONS
    )]
    Diff(DiffArgs),

    #[command(
        about = messages::CLI_RECHECK_ABOUT,
        override_usage = messages::CLI_RECHECK_USAGE,
        help_template = messages::CLI_HELP_TEMPLATE,
        next_help_heading = messages::CLI_HEADING_OPTIONS
    )]
    Recheck(Box<RecheckArgs>),

    #[command(
        about = messages::CLI_RULES_ABOUT,
        override_usage = messages::CLI_RULES_USAGE,
        help_template = messages::CLI_HELP_TEMPLATE,
        next_help_heading = messages::CLI_HEADING_OPTIONS
    )]
    Rules(RulesArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Profile {
    Quick,
    Standard,
    Deep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum FailLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Default, Args)]
pub struct OutputArgs {
    #[arg(long, value_name = "FILE", help = messages::CLI_SCAN_JSON, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub json: Option<PathBuf>,

    #[arg(long, value_name = "FILE", help = messages::CLI_SCAN_MARKDOWN, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub markdown: Option<PathBuf>,

    #[arg(long, value_name = "FILE", help = messages::CLI_SCAN_HTML, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub html: Option<PathBuf>,

    #[arg(long, value_name = "FILE", help = messages::CLI_SCAN_SARIF, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub sarif: Option<PathBuf>,

    #[arg(long, value_name = "FILE", help = messages::CLI_SCAN_CSV, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub csv: Option<PathBuf>,

    #[arg(short = 'o', long, value_name = "DIR", help = messages::CLI_SCAN_OUTPUT_DIR, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub output_dir: Option<PathBuf>,
}

impl OutputArgs {
    pub fn has_single_file(&self) -> bool {
        [
            &self.json,
            &self.markdown,
            &self.html,
            &self.sarif,
            &self.csv,
        ]
        .into_iter()
        .any(Option::is_some)
    }
}

#[derive(Debug, Clone, Args)]
pub struct ScanArgs {
    #[arg(value_name = "TARGET", required_unless_present = "targets_file", help = messages::CLI_SCAN_TARGET, help_heading = messages::CLI_HEADING_ARGUMENTS, display_order = 1)]
    pub target: Option<String>,

    #[arg(short = 'T', long, value_name = "FILE", help = messages::CLI_SCAN_TARGETS_FILE, help_heading = messages::CLI_HEADING_ARGUMENTS, display_order = 2)]
    pub targets_file: Option<PathBuf>,

    #[arg(long, value_enum, value_name = "PROFILE", help = messages::CLI_SCAN_PROFILE, help_heading = messages::CLI_HEADING_LIMITS)]
    pub profile: Option<Profile>,

    #[arg(long, value_enum, value_name = "SEVERITY", help = messages::CLI_SCAN_FAIL_ON, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub fail_on: Option<FailLevel>,

    #[arg(long, value_name = "FILE", help = messages::CLI_SCAN_JSONL, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub jsonl: Option<PathBuf>,

    #[command(flatten)]
    pub output: OutputArgs,

    #[arg(long, value_name = "FILE", help = messages::CLI_SCAN_RESUME, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub resume: Option<PathBuf>,

    #[arg(short = 'w', long, value_name = "FILE", help = messages::CLI_SCAN_WORDLIST, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub wordlist: Option<PathBuf>,

    #[arg(long, value_name = "FILE", help = messages::CLI_SCAN_SUBDOMAIN_WORDLIST, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub subdomain_wordlist: Option<PathBuf>,

    #[arg(long, help = messages::CLI_SCAN_NO_SUBDOMAINS, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub no_subdomains: bool,

    #[arg(long, help = messages::CLI_SCAN_NO_PASSIVE, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub no_passive: bool,

    #[arg(long, value_name = "PORTS", conflicts_with = "no_ports", help = messages::CLI_SCAN_PORTS, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub ports: Option<String>,

    #[arg(long, value_name = "N", conflicts_with = "no_ports", help = messages::CLI_SCAN_PORT_RATE, help_heading = messages::CLI_HEADING_LIMITS)]
    pub port_rate: Option<u32>,

    #[arg(long, help = messages::CLI_SCAN_NO_PORTS, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub no_ports: bool,

    #[arg(long, help = messages::CLI_SCAN_NO_CONTENT, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub no_content: bool,

    #[arg(long, help = messages::CLI_SCAN_NO_EXPOSURE, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub no_exposure: bool,

    #[arg(long, help = messages::CLI_SCAN_NO_TAKEOVER, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub no_takeover: bool,

    #[arg(long, value_name = "PATH", help = messages::CLI_RULES_PATH, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub rules: Vec<PathBuf>,

    #[arg(long, help = messages::CLI_SCAN_OFFLINE, help_heading = messages::CLI_HEADING_DISCOVERY)]
    pub offline: bool,

    #[arg(long, value_name = "N", help = messages::CLI_SCAN_RATE, help_heading = messages::CLI_HEADING_LIMITS)]
    pub rate: Option<u32>,

    #[arg(long, value_name = "N", help = messages::CLI_SCAN_CONCURRENCY, help_heading = messages::CLI_HEADING_LIMITS)]
    pub concurrency: Option<usize>,

    #[arg(long, value_name = "N", help = messages::CLI_SCAN_PARALLEL_HOSTS, help_heading = messages::CLI_HEADING_LIMITS)]
    pub parallel_hosts: Option<usize>,

    #[arg(long, value_name = "N", help = messages::CLI_SCAN_MAX_DEPTH, help_heading = messages::CLI_HEADING_LIMITS)]
    pub max_depth: Option<usize>,

    #[arg(long, value_name = "N", help = messages::CLI_SCAN_MAX_REQUESTS, help_heading = messages::CLI_HEADING_LIMITS)]
    pub max_requests: Option<usize>,

    #[arg(long, value_name = "MINUTES", help = messages::CLI_SCAN_MAX_MINUTES, help_heading = messages::CLI_HEADING_LIMITS)]
    pub max_minutes: Option<u64>,

    #[arg(long, value_name = "N", help = messages::CLI_SCAN_MAX_HOSTS, help_heading = messages::CLI_HEADING_LIMITS)]
    pub max_hosts: Option<usize>,

    #[arg(long, value_name = "COOKIES", conflicts_with = "targets_file", help = messages::CLI_SCAN_COOKIE, help_heading = messages::CLI_HEADING_SESSION)]
    pub cookie: Vec<String>,

    #[arg(short = 'H', long, value_name = "HEADER", conflicts_with = "targets_file", help = messages::CLI_SCAN_HEADER, help_heading = messages::CLI_HEADING_SESSION)]
    pub header: Vec<String>,

    #[arg(long, value_name = "HOST[:PORT]", help = messages::CLI_SCAN_SESSION_HOST, help_heading = messages::CLI_HEADING_SESSION)]
    pub session_host: Vec<String>,

    #[arg(long, value_name = "IP[:PORT]", help = messages::CLI_RESOLVER, help_heading = messages::CLI_HEADING_NETWORK)]
    pub resolver: Option<String>,

    #[arg(long, help = messages::CLI_SCAN_ALLOW_PRIVATE, help_heading = messages::CLI_HEADING_NETWORK)]
    pub allow_private: bool,

    #[arg(long, help = messages::CLI_SCAN_ALLOW_PUBLIC_SUFFIX, help_heading = messages::CLI_HEADING_NETWORK)]
    pub allow_public_suffix: bool,

    #[arg(long, help = messages::CLI_SCAN_INSECURE, help_heading = messages::CLI_HEADING_NETWORK)]
    pub insecure: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RecheckArgs {
    #[arg(value_name = "REPORT", required = true, help = messages::CLI_RECHECK_REPORT, help_heading = messages::CLI_HEADING_ARGUMENTS, display_order = 1)]
    pub reports: Vec<PathBuf>,

    #[command(flatten)]
    pub output: OutputArgs,

    #[arg(long, conflicts_with = "json", help = messages::CLI_RECHECK_IN_PLACE, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub in_place: bool,

    #[arg(long, value_enum, value_name = "SEVERITY", help = messages::CLI_SCAN_FAIL_ON, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub fail_on: Option<FailLevel>,

    #[arg(long, help = messages::CLI_RECHECK_FAIL_ON_NEW, help_heading = messages::CLI_HEADING_OUTPUT)]
    pub fail_on_new: bool,

    #[arg(long, help = messages::CLI_SCAN_OFFLINE)]
    pub offline: bool,

    #[arg(long, value_name = "PATH", help = messages::CLI_RULES_PATH)]
    pub rules: Vec<PathBuf>,

    #[arg(long, value_name = "IP[:PORT]", help = messages::CLI_RESOLVER)]
    pub resolver: Option<String>,
}

impl ScanArgs {
    pub fn new(target: &str) -> Self {
        Self {
            target: Some(target.to_owned()),
            targets_file: None,
            profile: None,
            fail_on: None,
            jsonl: None,
            output: OutputArgs::default(),
            resume: None,
            wordlist: None,
            subdomain_wordlist: None,
            no_subdomains: false,
            no_passive: false,
            ports: None,
            cookie: Vec::new(),
            header: Vec::new(),
            session_host: Vec::new(),
            port_rate: None,
            no_ports: false,
            no_content: false,
            no_exposure: false,
            no_takeover: false,
            rules: Vec::new(),
            offline: false,
            rate: None,
            concurrency: None,
            parallel_hosts: None,
            max_depth: None,
            max_requests: None,
            max_minutes: None,
            max_hosts: None,
            resolver: None,
            allow_private: false,
            allow_public_suffix: false,
            insecure: false,
        }
    }
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    #[arg(long, help = messages::CLI_UPDATE_FORCE)]
    pub force: bool,

    #[arg(long = "source", value_name = "NAME", help = messages::CLI_UPDATE_SOURCE)]
    pub sources: Vec<String>,

    #[arg(long = "cpe", value_name = "VENDOR:PRODUCT", help = messages::CLI_UPDATE_CPE)]
    pub cpes: Vec<String>,

    #[arg(long, value_name = "PATH", help = messages::CLI_RULES_PATH)]
    pub rules: Vec<PathBuf>,

    #[arg(long, value_name = "IP[:PORT]", help = messages::CLI_RESOLVER)]
    pub resolver: Option<String>,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    #[arg(value_name = "BEFORE", help = messages::CLI_DIFF_BEFORE, help_heading = messages::CLI_HEADING_ARGUMENTS, display_order = 1)]
    pub before: PathBuf,

    #[arg(value_name = "AFTER", help = messages::CLI_DIFF_AFTER, help_heading = messages::CLI_HEADING_ARGUMENTS, display_order = 2)]
    pub after: PathBuf,

    #[arg(long, help = messages::CLI_DIFF_JSON)]
    pub json: bool,

    #[arg(long, help = messages::CLI_DIFF_FAIL_ON_NEW)]
    pub fail_on_new: bool,
}

#[derive(Debug, Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    pub action: RulesAction,
}

#[derive(Debug, Subcommand)]
pub enum RulesAction {
    #[command(about = messages::CLI_RULES_LIST_ABOUT, help_template = messages::CLI_HELP_TEMPLATE)]
    List {
        #[arg(long, value_name = "PATH", help = messages::CLI_RULES_PATH)]
        rules: Vec<PathBuf>,
    },
    #[command(about = messages::CLI_RULES_CHECK_ABOUT, help_template = messages::CLI_HELP_TEMPLATE)]
    Check {
        #[arg(value_name = "PATH", required = true, help = messages::CLI_RULES_PATH)]
        paths: Vec<PathBuf>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn scan_requires_a_target() {
        assert!(Cli::try_parse_from(["findjector", "scan"]).is_err());
        assert!(Cli::try_parse_from(["findjector", "scan", "example.com"]).is_ok());
    }

    #[test]
    fn diff_arguments_keep_their_order() {
        let cli = Cli::try_parse_from(["findjector", "diff", "old.json", "new.json"]).unwrap();
        let Command::Diff(args) = cli.command else {
            panic!("diff expected");
        };
        assert_eq!(args.before, PathBuf::from("old.json"));
        assert_eq!(args.after, PathBuf::from("new.json"));
        let help = Cli::try_parse_from(["findjector", "diff", "--help"])
            .unwrap_err()
            .to_string();
        let before = help.find("<BEFORE>  ").unwrap();
        let after = help.find("<AFTER>  ").unwrap();
        assert!(before < after);
    }

    #[test]
    fn every_subcommand_parses() {
        assert!(
            Cli::try_parse_from(["findjector", "update", "--source", "kev", "--source", "nvd"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["findjector", "diff", "a.json", "b.json", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["findjector", "rules", "list"]).is_ok());
        assert!(Cli::try_parse_from(["findjector", "rules", "check", "x.toml"]).is_ok());
        assert!(Cli::try_parse_from(["findjector", "rules", "check"]).is_err());
        let cli = Cli::try_parse_from([
            "findjector",
            "scan",
            "example.com",
            "--html",
            "r.html",
            "--sarif",
            "r.sarif",
            "--csv",
            "r.csv",
            "-o",
            "out",
            "--rules",
            "a.toml",
            "--rules",
            "dir",
            "--offline",
            "--no-exposure",
            "--no-takeover",
            "--parallel-hosts",
            "3",
            "--resume",
            "state.json",
        ])
        .unwrap();
        let Command::Scan(args) = cli.command else {
            panic!("scan expected");
        };
        assert_eq!(args.rules.len(), 2);
        assert!(args.offline && args.no_exposure && args.no_takeover);
    }

    #[test]
    fn global_flags_work_after_subcommand() {
        let cli = Cli::try_parse_from(["findjector", "scan", "example.com", "--quiet"]).unwrap();
        assert!(cli.quiet);
    }
}
