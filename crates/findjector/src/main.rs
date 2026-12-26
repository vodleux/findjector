#![forbid(unsafe_code)]
#![allow(clippy::print_stderr)]

use std::collections::BTreeSet;
use std::process::ExitCode;

use clap::Parser;
use findjector::cancel::Cancel;
use findjector::cli::{
    Cli, Command, DiffArgs, RecheckArgs, RulesAction, RulesArgs, ScanArgs, UpdateArgs,
};
use findjector::config::{ReportOutputs, Settings};
use findjector::fingerprint::rules;
use findjector::fsio;
use findjector::intel::{Source, UpdateOptions, run_update};
use findjector::messages;
use findjector::output::{Console, EventSink};
use findjector::recheck::{self, RecheckPlan};
use findjector::report::model::ScanReport;
use findjector::report::{self, diff, print_recheck, print_summary, print_warnings};
use findjector::scan::run_scan;

const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_FINDINGS: u8 = 3;
const EXIT_FORCED: i32 = 130;
const EXIT_INTERRUPTED: i32 = 130;
const MAX_TARGETS: usize = 10_000;
const MAX_TARGET_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TARGET_LINE_BYTES: usize = 2_048;

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    runtime.block_on(async_main())
}

fn exit_code(code: i32) -> ExitCode {
    u8::try_from(code).map_or_else(|_| ExitCode::from(EXIT_ERROR), ExitCode::from)
}

async fn async_main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            return if error.use_stderr() {
                ExitCode::from(EXIT_USAGE)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    let console = Console::new(cli.quiet);
    match cli.command {
        Command::Diff(args) => run_diff(&console, &args),
        Command::Rules(args) => run_rules(&console, &args),
        Command::Scan(args) => {
            console.print_banner();
            let Some(mut settings) = load_settings(&console, cli.config.as_deref()) else {
                return ExitCode::from(EXIT_ERROR);
            };
            run_scans(&console, &mut settings, &args).await
        }
        Command::Update(args) => {
            console.print_banner();
            let Some(mut settings) = load_settings(&console, cli.config.as_deref()) else {
                return ExitCode::from(EXIT_ERROR);
            };
            run_update_command(&console, &mut settings, &args).await
        }
        Command::Recheck(args) => {
            console.print_banner();
            let Some(mut settings) = load_settings(&console, cli.config.as_deref()) else {
                return ExitCode::from(EXIT_ERROR);
            };
            match run_recheck_command(&console, &mut settings, &args).await {
                Ok(code) => code,
                Err(error) => {
                    console.error(&error);
                    ExitCode::from(EXIT_ERROR)
                }
            }
        }
    }
}

fn collect_targets(console: &Console, args: &ScanArgs) -> Result<Vec<String>, String> {
    let mut targets: Vec<String> = args.target.iter().cloned().collect();
    if let Some(path) = &args.targets_file {
        let lines = fsio::read_lines_bounded(
            path,
            &fsio::LineLimits {
                max_file_bytes: MAX_TARGET_FILE_BYTES,
                max_line_bytes: MAX_TARGET_LINE_BYTES,
                max_lines: MAX_TARGETS,
            },
        )
        .map_err(|error| {
            messages::targets_file_failed(&path.display().to_string(), &error.to_string())
        })?;
        if lines.truncated || lines.skipped_long_lines > 0 {
            console.warn(&messages::targets_file_incomplete(
                &path.display().to_string(),
                lines.lines.len(),
            ));
        }
        targets.extend(lines.lines);
    }
    let mut seen = BTreeSet::new();
    targets.retain(|target| seen.insert(target.clone()));
    if targets.is_empty() {
        return Err(messages::NO_TARGETS.to_owned());
    }
    if targets.len() > 1 && (args.output.has_single_file() || args.resume.is_some()) {
        return Err(messages::MULTI_TARGET_OUTPUTS.to_owned());
    }
    Ok(targets)
}

fn watch_interrupts(console: &Console, message: &'static str) -> Cancel {
    let cancel = Cancel::new();
    let flag = cancel.clone();
    let console = console.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            flag.cancel();
            console.warn(message);
            if tokio::signal::ctrl_c().await.is_ok() {
                std::process::exit(EXIT_FORCED);
            }
        }
    });
    cancel
}

async fn run_scans(console: &Console, settings: &mut Settings, args: &ScanArgs) -> ExitCode {
    let targets = match collect_targets(console, args) {
        Ok(targets) => targets,
        Err(error) => {
            console.error(&error);
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let events = match &args.jsonl {
        Some(path) => match EventSink::create(path) {
            Ok(sink) => Some(sink),
            Err(error) => {
                console.error(&messages::jsonl_create_failed(
                    &path.display().to_string(),
                    &error.to_string(),
                ));
                return ExitCode::from(EXIT_ERROR);
            }
        },
        None => None,
    };
    if !console.is_quiet() {
        console.warn(messages::AUTHORIZED_USE_REMINDER);
    }
    let cancel = watch_interrupts(console, messages::SCAN_STOPPING);
    let mut failed = false;
    let mut threshold_hit = false;
    let mut scanned = false;
    for target in &targets {
        if cancel.is_cancelled() {
            break;
        }
        let mut target_args = args.clone();
        target_args.target = Some(target.clone());
        let mut plan = match settings.apply_scan_args(&target_args) {
            Ok(plan) => plan,
            Err(error) => {
                console.error(&error.to_string());
                if !scanned && let Some(path) = &args.jsonl {
                    let _ = std::fs::remove_file(path);
                }
                return ExitCode::from(EXIT_ERROR);
            }
        };
        plan.events = events.clone();
        let outcome = run_scan(settings, &plan, target, console, &cancel).await;
        console.finish_stages();
        if let Some(reason) = &outcome.refused {
            print_warnings(console, &outcome.report);
            if args.targets_file.is_some() {
                console.error(&messages::target_failed(target, reason));
            } else {
                console.error(reason);
            }
        } else {
            scanned = true;
            print_summary(console, &outcome.report);
        }
        match outcome.exit_code {
            0 => {}
            EXIT_INTERRUPTED => return exit_code(EXIT_INTERRUPTED),
            _ => failed = true,
        }
        if let Some(level) = args.fail_on
            && report::worst_level(&outcome.report).is_some_and(|worst| worst >= level)
        {
            threshold_hit = true;
        }
    }
    if failed {
        ExitCode::from(EXIT_ERROR)
    } else if threshold_hit {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::SUCCESS
    }
}

fn load_settings(console: &Console, path: Option<&std::path::Path>) -> Option<Settings> {
    match Settings::load(path) {
        Ok(settings) => {
            for warning in &settings.warnings {
                console.warn(warning);
            }
            Some(settings)
        }
        Err(error) => {
            console.error(&error.to_string());
            None
        }
    }
}

async fn run_update_command(
    console: &Console,
    settings: &mut Settings,
    args: &UpdateArgs,
) -> ExitCode {
    if let Err(error) = settings.apply_resolver(args.resolver.as_deref()) {
        console.error(&error.to_string());
        return ExitCode::from(EXIT_ERROR);
    }
    let rules = match rules::load(&args.rules) {
        Ok(rules) => rules,
        Err(error) => {
            console.error(&error.to_string());
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let mut options = UpdateOptions::everything(&rules, args.force);
    if !args.sources.is_empty() {
        let mut selected = BTreeSet::new();
        for name in &args.sources {
            match Source::parse(name) {
                Some(source) => {
                    selected.insert(source);
                }
                None => {
                    console.error(&messages::unknown_source(name));
                    return ExitCode::from(EXIT_USAGE);
                }
            }
        }
        options.sources = selected;
    }
    if !args.cpes.is_empty() {
        let mut products = Vec::new();
        for text in &args.cpes {
            match rules::parse_cpe_pair(&text.to_ascii_lowercase()) {
                Some(pair) => products.push(pair),
                None => {
                    console.error(&messages::invalid_cpe_argument(text));
                    return ExitCode::from(EXIT_USAGE);
                }
            }
        }
        options.nvd_products = products;
        if args.sources.is_empty() {
            options.sources = BTreeSet::from([Source::Nvd]);
        }
    }
    if settings.nvd_api_key.is_none() && options.sources.contains(&Source::Nvd) {
        console.warn(messages::NVD_WITHOUT_KEY);
    }
    console.stage("update", messages::UPDATE_STARTED);
    let progress = |line: &str| console.info(line);
    let outcome = run_update(settings, &options, &progress).await;
    console.finish_stages();
    match outcome {
        Ok(report) if report.failures == 0 => {
            console.info(messages::UPDATE_DONE);
            ExitCode::SUCCESS
        }
        Ok(_) => {
            console.warn(messages::UPDATE_PARTIAL);
            ExitCode::from(EXIT_ERROR)
        }
        Err(error) => {
            console.error(&error.to_string());
            ExitCode::from(EXIT_ERROR)
        }
    }
}

async fn run_recheck_command(
    console: &Console,
    settings: &mut Settings,
    args: &RecheckArgs,
) -> Result<ExitCode, String> {
    settings
        .apply_resolver(args.resolver.as_deref())
        .map_err(|error| error.to_string())?;
    let rules = rules::load(&args.rules).map_err(|error| error.to_string())?;
    if args.reports.len() > 1 && args.output.has_single_file() {
        console.error(messages::RECHECK_NEEDS_OUTPUT_DIR);
        return Ok(ExitCode::from(EXIT_USAGE));
    }
    let mut failed = false;
    let mut stems = BTreeSet::new();
    let mut reports = Vec::new();
    for path in &args.reports {
        match read_report(path) {
            Ok(before) => {
                let stem = recheck::output_stem(&before);
                if args.output.output_dir.is_some() && !stems.insert(stem.clone()) {
                    console.error(&messages::recheck_same_target(before.target.as_str()));
                    return Ok(ExitCode::from(EXIT_USAGE));
                }
                reports.push((path, stem, before));
            }
            Err(error) => {
                console.error(&error);
                failed = true;
            }
        }
    }
    let cancel = watch_interrupts(console, messages::RECHECK_STOPPING);
    let mut attention = false;
    for (path, stem, before) in &reports {
        let mut output = args.output.clone();
        if args.in_place {
            output.json = Some(std::fs::canonicalize(path).unwrap_or_else(|_| (*path).clone()));
        }
        let plan = RecheckPlan {
            offline: args.offline,
            outputs: ReportOutputs::from_args(&output, stem).map_err(|error| error.to_string())?,
        };
        let outcome = recheck::run_recheck(settings, &plan, &rules, before, console, &cancel).await;
        console.finish_stages();
        if outcome.interrupted {
            console.warn(messages::RECHECK_INTERRUPTED);
            return Ok(exit_code(EXIT_INTERRUPTED));
        }
        print_recheck(console, before, &outcome.report, &outcome.changes);
        failed |= !outcome.written;
        attention |= args.fail_on_new && outcome.changes.needs_attention();
        attention |= args.fail_on.is_some_and(|level| {
            report::worst_level(&outcome.report).is_some_and(|worst| worst >= level)
        });
    }
    Ok(if failed {
        ExitCode::from(EXIT_ERROR)
    } else if attention {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::SUCCESS
    })
}

fn read_report(path: &std::path::Path) -> Result<ScanReport, String> {
    report::read_json(path).map_err(|error| {
        messages::report_read_failed(&path.display().to_string(), &error.to_string())
    })
}

fn run_diff(console: &Console, args: &DiffArgs) -> ExitCode {
    let (before, after) = match (read_report(&args.before), read_report(&args.after)) {
        (Ok(before), Ok(after)) => (before, after),
        (Err(error), _) | (_, Err(error)) => {
            console.error(&error);
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let changes = diff::compare(&before, &after);
    if args.json {
        match serde_json::to_string_pretty(&changes) {
            Ok(text) => console.raw(&format!("{text}\n")),
            Err(error) => {
                console.error(&error.to_string());
                return ExitCode::from(EXIT_ERROR);
            }
        }
    } else {
        console.raw(&diff::render_markdown(&changes));
    }
    if args.fail_on_new && changes.adds_findings() {
        return ExitCode::from(EXIT_FINDINGS);
    }
    ExitCode::SUCCESS
}

fn run_rules(console: &Console, args: &RulesArgs) -> ExitCode {
    let paths = match &args.action {
        RulesAction::List { rules } => rules.clone(),
        RulesAction::Check { paths } => paths.clone(),
    };
    let loaded = match rules::load(&paths) {
        Ok(loaded) => loaded,
        Err(error) => {
            console.error(&error.to_string());
            return ExitCode::from(EXIT_ERROR);
        }
    };
    match &args.action {
        RulesAction::Check { .. } => {
            console.result(&messages::rules_valid(
                loaded.products.len(),
                loaded.rule_count(),
                loaded.probes.len(),
            ));
        }
        RulesAction::List { .. } => {
            for product in &loaded.products {
                let cpes: Vec<String> = product
                    .cpes
                    .iter()
                    .map(|(vendor, name)| format!("{vendor}:{name}"))
                    .collect();
                console.result(&messages::rules_list_line(
                    &product.id,
                    &product.name,
                    &product.category,
                    &cpes.join(" "),
                ));
            }
            console.result(&messages::rules_valid(
                loaded.products.len(),
                loaded.rule_count(),
                loaded.probes.len(),
            ));
        }
    }
    ExitCode::SUCCESS
}
