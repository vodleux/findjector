use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::messages;
use crate::sanitize;
use crate::terminal::{self, Tone, display_width, fit, paint};

const BANNER: &str = include_str!("../assets/banner.txt");
const LINE_LIMIT: usize = 4_000;
const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const FRAME_INTERVAL: Duration = Duration::from_millis(90);
const WIDTH_REFRESH_FRAMES: usize = 30;
const BAR_CELLS: usize = 12;
const ACTIVE_SHOWN: usize = 2;
const MIN_DETAIL: usize = 12;
const CLEAR_LINE: &str = "\r\u{1b}[2K";

#[derive(Debug, Clone)]
pub struct EventSink {
    file: Arc<Mutex<File>>,
}

impl EventSink {
    pub fn create(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: Arc::new(Mutex::new(crate::fsio::create_private_new(path)?)),
        })
    }

    pub fn emit(&self, event: &serde_json::Value) {
        let Ok(mut line) = serde_json::to_vec(event) else {
            return;
        };
        line.push(b'\n');
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = file.write_all(&line).and_then(|()| file.flush());
    }
}

#[derive(Debug)]
struct Stage {
    label: String,
    detail: String,
    started: Instant,
    total: usize,
    done: usize,
    active: BTreeSet<String>,
    ports: Option<(Arc<AtomicU64>, usize)>,
}

#[derive(Debug)]
struct LiveState {
    stage: Option<Stage>,
    drawn: bool,
    frame: usize,
    width: usize,
    requests: Option<Arc<AtomicU64>>,
}

#[derive(Debug)]
struct Live {
    state: Mutex<LiveState>,
    running: AtomicBool,
}

#[derive(Debug, Clone)]
pub struct Console {
    quiet: bool,
    colour: bool,
    live: Option<Arc<Live>>,
}

fn elapsed_text(duration: Duration) -> String {
    let seconds = duration.as_secs();
    let minutes = seconds / 60;
    if minutes >= 60 {
        format!("{}:{:02}:{:02}", minutes / 60, minutes % 60, seconds % 60)
    } else {
        format!("{minutes:02}:{:02}", seconds % 60)
    }
}

pub fn group_digits(value: u64) -> String {
    let digits = value.to_string();
    let mut output = String::new();
    let count = digits.chars().count();
    for (index, ch) in digits.chars().enumerate() {
        let left = count.saturating_sub(index);
        if index > 0 && left % 3 == 0 {
            output.push(',');
        }
        output.push(ch);
    }
    output
}

fn progress_cells(done: usize, total: usize) -> usize {
    done.min(total)
        .saturating_mul(BAR_CELLS)
        .checked_div(total)
        .unwrap_or(0)
}

impl Live {
    fn status_line(state: &LiveState, colour: bool) -> Option<String> {
        let stage = state.stage.as_ref()?;
        let frame = state
            .frame
            .checked_rem(FRAMES.len())
            .and_then(|index| FRAMES.get(index))
            .copied()
            .unwrap_or("·");
        let head = format!("{frame} {}  ", stage.label);
        let ports = stage.ports.as_ref().map(|(checked, total)| {
            let checked = usize::try_from(checked.load(Ordering::Relaxed)).unwrap_or(*total);
            (checked.min(*total), *total)
        });
        let (bar_done, bar_left, counter) = if stage.total > 0 {
            let filled = match &ports {
                Some((checked, total)) => progress_cells(*checked, *total),
                None => progress_cells(stage.done, stage.total),
            };
            (
                "█".repeat(filled),
                "░".repeat(BAR_CELLS.saturating_sub(filled)),
                format!(" {}/{}  ", stage.done, stage.total),
            )
        } else {
            (String::new(), String::new(), String::new())
        };
        let middle = if stage.active.is_empty() {
            stage.detail.clone()
        } else {
            let mut names: Vec<&str> = stage
                .active
                .iter()
                .take(ACTIVE_SHOWN)
                .map(String::as_str)
                .collect();
            let extra = stage.active.len().saturating_sub(ACTIVE_SHOWN);
            let more = format!("+{extra}");
            if extra > 0 {
                names.push(&more);
            }
            names.join(", ")
        };
        let elapsed = format!("  {}", elapsed_text(stage.started.elapsed()));
        let grouped = |count: usize| group_digits(u64::try_from(count).unwrap_or(u64::MAX));
        let requests = match ports {
            Some((checked, total)) => {
                Some(messages::live_ports(&grouped(checked), &grouped(total)))
            }
            None => state
                .requests
                .as_ref()
                .map(|counter| counter.load(Ordering::Relaxed))
                .filter(|sent| *sent > 0)
                .map(|sent| messages::live_requests(&group_digits(sent))),
        }
        .map(|text| format!("  {text}"))
        .unwrap_or_default();
        let limit = state.width.saturating_sub(1);
        let width_of = |parts: &[&str]| {
            parts
                .iter()
                .map(|part| display_width(part))
                .fold(0usize, usize::saturating_add)
        };
        let mut show_bar = true;
        let mut show_requests = true;
        loop {
            let used = width_of(&[
                head.as_str(),
                if show_bar { bar_done.as_str() } else { "" },
                if show_bar { bar_left.as_str() } else { "" },
                counter.as_str(),
                if show_requests { requests.as_str() } else { "" },
                elapsed.as_str(),
            ]);
            if used.saturating_add(MIN_DETAIL) <= limit || (!show_bar && !show_requests) {
                let room = limit.saturating_sub(used);
                let mut line = paint(colour, Tone::Accent, frame);
                line.push_str(&paint(colour, Tone::Bold, &format!(" {}", stage.label)));
                line.push_str("  ");
                if show_bar {
                    line.push_str(&paint(colour, Tone::Accent, &bar_done));
                    line.push_str(&paint(colour, Tone::Dim, &bar_left));
                }
                line.push_str(&counter);
                line.push_str(&fit(&middle, room));
                if show_requests {
                    line.push_str(&paint(colour, Tone::Info, &requests));
                }
                line.push_str(&paint(colour, Tone::Dim, &elapsed));
                return Some(line);
            }
            if show_requests {
                show_requests = false;
            } else {
                show_bar = false;
            }
        }
    }

    fn clear(state: &mut LiveState, stderr: &mut impl Write) {
        if state.drawn {
            let _ = stderr.write_all(CLEAR_LINE.as_bytes());
            state.drawn = false;
        }
    }

    fn draw(state: &mut LiveState, colour: bool, stderr: &mut impl Write) {
        if let Some(line) = Self::status_line(state, colour) {
            let _ = write!(stderr, "{CLEAR_LINE}{line}");
            state.drawn = true;
        }
        let _ = stderr.flush();
    }

    fn animate(live: &Arc<Self>, colour: bool) {
        if live.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let worker = Arc::clone(live);
        let spawned = thread::Builder::new()
            .name("findjector-status".to_owned())
            .spawn(move || {
                let mut ticks: usize = 0;
                loop {
                    thread::sleep(FRAME_INTERVAL);
                    ticks = ticks.wrapping_add(1);
                    let width = ticks
                        .is_multiple_of(WIDTH_REFRESH_FRAMES)
                        .then(terminal::terminal_width);
                    let mut state = worker.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if state.stage.is_none() {
                        continue;
                    }
                    if let Some(width) = width {
                        state.width = width;
                    }
                    state.frame = state.frame.wrapping_add(1);
                    let mut stderr = io::stderr().lock();
                    Self::draw(&mut state, colour, &mut stderr);
                }
            });
        if spawned.is_err() {
            live.running.store(false, Ordering::SeqCst);
        }
    }
}

impl Console {
    pub fn new(quiet: bool) -> Self {
        let stderr_terminal = io::stderr().is_terminal();
        let colour = !quiet && terminal::colour_allowed(stderr_terminal);
        let live = (!quiet && terminal::animation_allowed(stderr_terminal)).then(|| {
            Arc::new(Live {
                state: Mutex::new(LiveState {
                    stage: None,
                    drawn: false,
                    frame: 0,
                    width: terminal::terminal_width(),
                    requests: None,
                }),
                running: AtomicBool::new(false),
            })
        });
        Self {
            quiet,
            colour,
            live,
        }
    }

    pub fn is_quiet(&self) -> bool {
        self.quiet
    }

    fn paint(&self, tone: Tone, text: &str) -> String {
        paint(self.colour, tone, text)
    }

    fn clean(message: &str) -> String {
        sanitize::strip_unsafe(message, LINE_LIMIT)
    }

    fn emit_stderr(&self, line: &str) {
        match &self.live {
            Some(live) => {
                let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
                let mut stderr = io::stderr().lock();
                Live::clear(&mut state, &mut stderr);
                let _ = writeln!(stderr, "{line}");
                Live::draw(&mut state, self.colour, &mut stderr);
            }
            None => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "{line}");
            }
        }
    }

    fn with_cleared_status(&self, write: impl FnOnce()) {
        match &self.live {
            Some(live) => {
                let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
                {
                    let mut stderr = io::stderr().lock();
                    Live::clear(&mut state, &mut stderr);
                    let _ = stderr.flush();
                }
                write();
                let mut stderr = io::stderr().lock();
                Live::draw(&mut state, self.colour, &mut stderr);
            }
            None => write(),
        }
    }

    pub fn print_banner(&self) {
        if self.quiet || !io::stderr().is_terminal() {
            return;
        }
        for line in BANNER.lines() {
            self.emit_stderr(&self.paint(Tone::Accent, line));
        }
        self.emit_stderr(&format!(
            "{}  {}\n",
            self.paint(Tone::Dim, messages::PRODUCT_TAGLINE),
            self.paint(Tone::Accent, messages::PRODUCT_URL)
        ));
    }

    pub fn track_requests(&self, counter: Arc<AtomicU64>) {
        if let Some(live) = &self.live {
            let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.requests = Some(counter);
        }
    }

    pub fn stage(&self, key: &str, detail: &str) {
        if self.quiet {
            return;
        }
        let detail = Self::clean(detail);
        let Some(live) = &self.live else {
            if !detail.is_empty() {
                self.info(&messages::scan_progress(key, &detail));
            }
            return;
        };
        self.complete_stage();
        {
            let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.stage = Some(Stage {
                label: messages::stage_label(key).to_owned(),
                detail,
                started: Instant::now(),
                total: 0,
                done: 0,
                active: BTreeSet::new(),
                ports: None,
            });
            let mut stderr = io::stderr().lock();
            Live::draw(&mut state, self.colour, &mut stderr);
        }
        Live::animate(live, self.colour);
    }

    pub fn expect_items(&self, count: usize) {
        if let Some(live) = &self.live {
            let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(stage) = state.stage.as_mut() {
                stage.total = stage.total.saturating_add(count);
            }
        }
    }

    pub fn count_ports(&self, checked: Arc<AtomicU64>, total: usize) {
        if let Some(live) = &self.live {
            let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(stage) = state.stage.as_mut() {
                stage.ports = Some((checked, total));
            }
        }
    }

    fn item_label(name: &str) -> String {
        let clean = Self::clean(name);
        let bare = clean
            .strip_prefix("https://")
            .or_else(|| clean.strip_prefix("http://"))
            .unwrap_or(&clean);
        bare.trim_end_matches('/').to_owned()
    }

    pub fn item_started(&self, name: &str) {
        let name = Self::item_label(name);
        match &self.live {
            Some(live) => {
                let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(stage) = state.stage.as_mut() {
                    stage.active.insert(name);
                }
            }
            None => self.info(&messages::scan_progress("host", &name)),
        }
    }

    pub fn item_finished(&self, name: &str, summary: &str) {
        if self.quiet {
            return;
        }
        let name = Self::item_label(name);
        let summary = Self::clean(summary);
        let Some(live) = &self.live else {
            self.info(&messages::item_finished(&name, &summary));
            return;
        };
        {
            let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(stage) = state.stage.as_mut() {
                stage.active.remove(&name);
                stage.done = stage.done.saturating_add(1);
            }
        }
        self.emit_stderr(&format!(
            "  {} {}  {}",
            self.paint(Tone::Good, "✓"),
            name,
            self.paint(Tone::Dim, &summary)
        ));
    }

    fn complete_stage(&self) {
        let Some(live) = &self.live else { return };
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(stage) = state.stage.take() else {
            return;
        };
        let mut stderr = io::stderr().lock();
        Live::clear(&mut state, &mut stderr);
        let mut line = format!(
            "{} {}",
            paint(self.colour, Tone::Good, "✓"),
            paint(self.colour, Tone::Bold, &stage.label)
        );
        if stage.total > 0 {
            line.push_str(&format!("  {}/{}", stage.done, stage.total));
        } else if !stage.detail.is_empty() {
            line.push_str(&format!("  {}", stage.detail));
        }
        line.push_str(&paint(
            self.colour,
            Tone::Dim,
            &format!("  {}", elapsed_text(stage.started.elapsed())),
        ));
        let _ = writeln!(stderr, "{line}");
        let _ = stderr.flush();
    }

    pub fn finish_stages(&self) {
        self.complete_stage();
        if let Some(live) = &self.live {
            let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut stderr = io::stderr().lock();
            Live::clear(&mut state, &mut stderr);
            let _ = stderr.flush();
        }
    }

    pub fn info(&self, message: &str) {
        if self.quiet {
            return;
        }
        self.emit_stderr(&format!(
            "{} {}",
            self.paint(Tone::Accent, "›"),
            Self::clean(message)
        ));
    }

    pub fn result(&self, message: &str) {
        let line = Self::clean(message);
        self.with_cleared_status(|| {
            let mut stdout = io::stdout().lock();
            let _ = writeln!(stdout, "{line}");
            let _ = stdout.flush();
        });
    }

    pub fn block(&self, lines: &[String]) {
        self.with_cleared_status(|| {
            let mut stdout = io::stdout().lock();
            for line in lines {
                let _ = writeln!(stdout, "{line}");
            }
            let _ = stdout.flush();
        });
    }

    pub fn raw(&self, text: &str) {
        let text = sanitize::strip_unsafe_lines(text);
        self.with_cleared_status(|| {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(text.as_bytes());
            let _ = stdout.flush();
        });
    }

    pub fn warn(&self, message: &str) {
        self.emit_stderr(&format!(
            "{} {}",
            self.paint(Tone::Warn, "!"),
            Self::clean(message)
        ));
    }

    pub fn error(&self, message: &str) {
        self.emit_stderr(&format!(
            "{} {}",
            self.paint(Tone::Bad, "error:"),
            Self::clean(message)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_are_grouped() {
        assert_eq!(group_digits(0), "0");
        assert_eq!(group_digits(999), "999");
        assert_eq!(group_digits(1_284), "1,284");
        assert_eq!(group_digits(12_345_678), "12,345,678");
    }

    #[test]
    fn elapsed_is_compact() {
        assert_eq!(elapsed_text(Duration::from_secs(5)), "00:05");
        assert_eq!(elapsed_text(Duration::from_secs(602)), "10:02");
        assert_eq!(elapsed_text(Duration::from_secs(3_725)), "1:02:05");
    }

    #[test]
    fn bar_tracks_progress() {
        assert_eq!(progress_cells(0, 8), 0);
        assert_eq!(progress_cells(8, 8), BAR_CELLS);
        assert_eq!(progress_cells(4, 8), BAR_CELLS / 2);
        assert_eq!(progress_cells(9, 8), BAR_CELLS);
        assert_eq!(progress_cells(3, 0), 0);
    }

    #[test]
    fn status_line_fits_the_terminal() {
        let state = LiveState {
            stage: Some(Stage {
                label: "Scanning hosts".to_owned(),
                detail: String::new(),
                started: Instant::now(),
                total: 8,
                done: 3,
                active: [
                    "https://autodiscover.vodleux.com",
                    "https://cpanel.vodleux.com",
                    "https://webmail.vodleux.com",
                ]
                .iter()
                .map(|name| (*name).to_owned())
                .collect(),
                ports: None,
            }),
            drawn: false,
            frame: 4,
            width: 60,
            requests: Some(Arc::new(AtomicU64::new(1_284))),
        };
        let line = Live::status_line(&state, false).unwrap();
        assert!(display_width(&line) < 60, "{line}");
        assert!(line.starts_with("⠼ Scanning hosts"), "{line}");
        assert!(line.contains("3/8"), "{line}");
        let wide = LiveState {
            width: 120,
            ..state
        };
        let line = Live::status_line(&wide, false).unwrap();
        assert!(display_width(&line) < 120, "{line}");
        assert!(line.contains("1,284 requests"), "{line}");
        assert!(line.contains("autodiscover.vodleux.com"), "{line}");
    }

    #[test]
    fn the_port_check_counts_ports_instead_of_requests() {
        let state = LiveState {
            stage: Some(Stage {
                label: "Checking ports".to_owned(),
                detail: String::new(),
                started: Instant::now(),
                total: 1,
                done: 0,
                active: BTreeSet::from(["192.0.2.1".to_owned()]),
                ports: Some((Arc::new(AtomicU64::new(32_768)), 65_535)),
            }),
            drawn: false,
            frame: 0,
            width: 100,
            requests: Some(Arc::new(AtomicU64::new(5))),
        };
        let line = Live::status_line(&state, false).unwrap();
        assert!(line.contains("32,768/65,535 ports"), "{line}");
        assert!(!line.contains("requests"), "{line}");
        assert_eq!(line.matches('█').count(), BAR_CELLS / 2, "{line}");
    }
}
