use std::collections::BTreeSet;
use std::env;
use std::fs::File;
use std::io::IsTerminal;
use std::process::{Command, Stdio};

use crate::config::ENV_NO_COLOR;
use crate::messages;
use crate::sanitize;

const MIN_WIDTH: usize = 40;
const MAX_WIDTH: usize = 220;
const DEFAULT_TERMINAL_WIDTH: usize = 100;
const DEFAULT_PIPE_WIDTH: usize = 140;
const CELL_LIMIT: usize = 8_000;
const STTY_PATHS: [&str; 2] = ["/bin/stty", "/usr/bin/stty"];
const ELLIPSIS: char = '…';
const SQUEEZE_FLOOR: usize = 3;

const RESET: &str = "\u{1b}[0m";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Bold,
    Dim,
    Accent,
    Good,
    Info,
    Warn,
    Bad,
    Critical,
}

impl Tone {
    fn code(self) -> &'static str {
        match self {
            Self::Plain => "",
            Self::Bold => "\u{1b}[1m",
            Self::Dim => "\u{1b}[2m",
            Self::Accent => "\u{1b}[38;5;41m",
            Self::Good => "\u{1b}[32m",
            Self::Info => "\u{1b}[36m",
            Self::Warn => "\u{1b}[33m",
            Self::Bad => "\u{1b}[31m",
            Self::Critical => "\u{1b}[1;31m",
        }
    }
}

pub fn paint(colour: bool, tone: Tone, text: &str) -> String {
    if !colour || tone == Tone::Plain || text.is_empty() {
        return text.to_owned();
    }
    format!("{}{text}{RESET}", tone.code())
}

fn dumb_terminal() -> bool {
    env::var("TERM").is_ok_and(|term| term == "dumb")
}

pub fn colour_allowed(stream_is_terminal: bool) -> bool {
    stream_is_terminal && env::var_os(ENV_NO_COLOR).is_none() && !dumb_terminal()
}

pub fn animation_allowed(stream_is_terminal: bool) -> bool {
    stream_is_terminal && !dumb_terminal()
}

pub fn stdout_colour() -> bool {
    colour_allowed(std::io::stdout().is_terminal())
}

pub fn stdout_width() -> usize {
    if std::io::stdout().is_terminal() {
        terminal_width()
    } else {
        DEFAULT_PIPE_WIDTH
    }
}

pub fn terminal_width() -> usize {
    columns_from_env()
        .or_else(columns_from_stty)
        .unwrap_or(DEFAULT_TERMINAL_WIDTH)
        .clamp(MIN_WIDTH, MAX_WIDTH)
}

fn columns_from_env() -> Option<usize> {
    env::var("COLUMNS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|columns| *columns > 0)
}

fn columns_from_stty() -> Option<usize> {
    let tty = File::open("/dev/tty").ok()?;
    let program = STTY_PATHS
        .iter()
        .find(|path| std::path::Path::new(path).exists())?;
    let output = Command::new(program)
        .arg("size")
        .stdin(Stdio::from(tty))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    text.split_whitespace()
        .nth(1)?
        .parse::<usize>()
        .ok()
        .filter(|columns| *columns > 0)
}

fn char_width(ch: char) -> usize {
    let code = u32::from(ch);
    if matches!(code, 0x0300..=0x036F | 0x200B..=0x200F | 0xFE00..=0xFE0F) {
        return 0;
    }
    if matches!(
        code,
        0x1100..=0x115F
            | 0x2E80..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE30..=0xFE4F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1F64F
            | 0x1F900..=0x1F9FF
            | 0x20000..=0x3FFFD
    ) {
        return 2;
    }
    1
}

pub fn display_width(text: &str) -> usize {
    text.chars()
        .map(char_width)
        .fold(0usize, usize::saturating_add)
}

pub fn fit(text: &str, width: usize) -> String {
    if display_width(text) <= width {
        return text.to_owned();
    }
    if width == 0 {
        return String::new();
    }
    let budget = width.saturating_sub(1);
    let mut used = 0usize;
    let mut output = String::new();
    for ch in text.chars() {
        let next = used.saturating_add(char_width(ch));
        if next > budget {
            break;
        }
        used = next;
        output.push(ch);
    }
    output.push(ELLIPSIS);
    output
}

fn pad(text: &str, width: usize, align: Align) -> String {
    let fill = " ".repeat(width.saturating_sub(display_width(text)));
    match align {
        Align::Left => format!("{text}{fill}"),
        Align::Right => format!("{fill}{text}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    Left,
    Right,
}

#[derive(Debug, Clone)]
pub struct Column {
    header: String,
    align: Align,
    min: usize,
    flexible: bool,
    priority: u8,
    wrap: bool,
    optional: Option<u8>,
}

impl Column {
    pub fn fixed(header: &str) -> Self {
        Self {
            header: header.to_owned(),
            align: Align::Left,
            min: display_width(header),
            flexible: false,
            priority: 1,
            wrap: false,
            optional: None,
        }
    }

    pub fn flexible(header: &str, min: usize) -> Self {
        Self {
            header: header.to_owned(),
            align: Align::Left,
            min: min.max(1),
            flexible: true,
            priority: 1,
            wrap: false,
            optional: None,
        }
    }

    #[must_use]
    pub fn wrapped(mut self) -> Self {
        self.wrap = true;
        self
    }

    #[must_use]
    pub fn optional(mut self, rank: u8) -> Self {
        self.optional = Some(rank);
        self
    }

    pub fn shrink_first(mut self) -> Self {
        self.priority = 0;
        self
    }

    pub fn keep(mut self) -> Self {
        self.priority = 2;
        self
    }

    pub fn header(&self) -> &str {
        &self.header
    }

    pub fn is_right_aligned(&self) -> bool {
        self.align == Align::Right
    }

    pub fn right(mut self) -> Self {
        self.align = Align::Right;
        self
    }
}

#[derive(Debug, Clone)]
pub struct Cell {
    text: String,
    tone: Tone,
    link: Option<String>,
    signal: bool,
}

impl Cell {
    pub fn new(text: &str, tone: Tone) -> Self {
        Self {
            text: sanitize::strip_unsafe(text, CELL_LIMIT),
            tone,
            link: None,
            signal: false,
        }
    }

    #[must_use]
    pub fn signal(mut self) -> Self {
        self.signal = true;
        self
    }

    pub fn is_signal(&self) -> bool {
        self.signal
    }

    #[must_use]
    pub fn link(mut self, url: &str) -> Self {
        self.link = Some(url.to_owned());
        self
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn tone(&self) -> Tone {
        self.tone
    }

    pub fn url(&self) -> Option<&str> {
        self.link.as_deref()
    }

    pub fn lines(lines: &[String], tone: Tone) -> Self {
        let cleaned: Vec<String> = lines
            .iter()
            .map(|line| sanitize::strip_unsafe(line, CELL_LIMIT))
            .filter(|line| !line.trim().is_empty())
            .collect();
        Self {
            text: cleaned.join("\n"),
            tone,
            link: None,
            signal: false,
        }
    }

    pub fn plain(text: &str) -> Self {
        Self::new(text, Tone::Plain)
    }

    pub fn dim(text: &str) -> Self {
        Self::new(text, Tone::Dim)
    }
}

fn pick<T: Clone>(items: &[T], visible: impl Fn(&usize) -> bool) -> Vec<T> {
    items
        .iter()
        .enumerate()
        .filter(|(index, _)| visible(index))
        .map(|(_, item)| item.clone())
        .collect()
}

#[derive(Debug, Clone)]
pub struct Table {
    title: String,
    caption: String,
    columns: Vec<Column>,
    rows: Vec<Vec<Cell>>,
    footer: Option<String>,
}

impl Table {
    pub fn new(title: &str, columns: Vec<Column>) -> Self {
        Self {
            title: title.to_owned(),
            caption: String::new(),
            columns,
            rows: Vec::new(),
            footer: None,
        }
    }

    pub fn caption(&mut self, caption: &str) {
        caption.clone_into(&mut self.caption);
    }

    pub fn push(&mut self, row: Vec<Cell>) {
        self.rows.push(row);
    }

    pub fn footer(&mut self, footer: &str) {
        self.footer = Some(footer.to_owned());
    }

    pub fn wrap_flexible(&mut self) {
        for column in &mut self.columns {
            if column.flexible {
                column.wrap = true;
            }
        }
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn caption_text(&self) -> &str {
        &self.caption
    }

    pub fn footer_text(&self) -> Option<&str> {
        self.footer.as_deref()
    }

    pub fn columns(&self) -> &[Column] {
        &self.columns
    }

    pub fn rows(&self) -> &[Vec<Cell>] {
        &self.rows
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    fn natural_widths(&self) -> Vec<usize> {
        self.columns
            .iter()
            .enumerate()
            .map(|(index, column)| {
                self.rows
                    .iter()
                    .filter_map(|row| row.get(index))
                    .map(|cell| cell.text.split('\n').map(display_width).max().unwrap_or(0))
                    .chain(std::iter::once(display_width(&column.header)))
                    .max()
                    .unwrap_or(1)
                    .max(1)
            })
            .collect()
    }

    fn widths(&self, total: usize) -> Vec<usize> {
        let mut widths = self.natural_widths();
        let frame = self.columns.len().saturating_mul(3).saturating_add(1);
        let available = total.saturating_sub(frame);
        for squeeze in [false, true] {
            loop {
                let used = widths.iter().copied().fold(0usize, usize::saturating_add);
                if used <= available {
                    return widths;
                }
                let widest = widths
                    .iter()
                    .enumerate()
                    .filter(|(index, width)| {
                        self.columns.get(*index).is_some_and(|column| {
                            let floor = if squeeze { SQUEEZE_FLOOR } else { column.min };
                            (squeeze || column.flexible) && **width > floor
                        })
                    })
                    .max_by_key(|(index, width)| {
                        let priority = if squeeze {
                            0
                        } else {
                            self.columns.get(*index).map_or(0, |column| column.priority)
                        };
                        (std::cmp::Reverse(priority), **width)
                    })
                    .map(|(index, _)| index);
                let Some(index) = widest else { break };
                if let Some(width) = widths.get_mut(index) {
                    *width = width.saturating_sub(1);
                }
            }
        }
        widths
    }

    pub fn render(&self, total_width: usize, colour: bool) -> Vec<String> {
        self.render_with(total_width, &AnsiPainter { colour })
    }

    fn hidden_columns(&self, total: usize) -> BTreeSet<usize> {
        let needed: Vec<usize> = self
            .natural_widths()
            .into_iter()
            .zip(&self.columns)
            .map(|(natural, column)| {
                let width = if column.flexible {
                    natural.min(column.min)
                } else {
                    natural
                };
                width.saturating_add(3)
            })
            .collect();
        let mut hidden = BTreeSet::new();
        loop {
            let used = needed
                .iter()
                .enumerate()
                .filter(|(index, _)| !hidden.contains(index))
                .fold(1_usize, |sum, (_, width)| sum.saturating_add(*width));
            if used <= total {
                return hidden;
            }
            let next = self
                .columns
                .iter()
                .enumerate()
                .filter(|(index, _)| !hidden.contains(index))
                .filter_map(|(index, column)| column.optional.map(|rank| (rank, index)))
                .max();
            match next {
                Some((_, index)) => hidden.insert(index),
                None => return hidden,
            };
        }
    }

    pub fn render_with(&self, total_width: usize, painter: &dyn Painter) -> Vec<String> {
        let hidden = self.hidden_columns(total_width);
        if hidden.is_empty() {
            return self.render_all(total_width, painter);
        }
        let visible = |index: &usize| !hidden.contains(index);
        let mut narrow = self.clone();
        narrow.columns = pick(&self.columns, visible);
        narrow.rows = self.rows.iter().map(|row| pick(row, visible)).collect();
        let names: Vec<&str> = hidden
            .iter()
            .filter_map(|index| self.columns.get(*index))
            .map(Column::header)
            .collect();
        let mut lines = narrow.render_all(total_width, painter);
        lines.push(painter.paint(
            Part::Footer,
            &fit(
                &format!("  {}", messages::view_hidden_columns(&names.join(", "))),
                total_width,
            ),
        ));
        lines
    }

    fn render_all(&self, total_width: usize, painter: &dyn Painter) -> Vec<String> {
        let widths = self.widths(total_width);
        let border = |left: &str, join: &str, right: &str| {
            let middle: Vec<String> = widths
                .iter()
                .map(|width| "─".repeat(width.saturating_add(2)))
                .collect();
            painter.paint(Part::Frame, &format!("{left}{}{right}", middle.join(join)))
        };
        let bar = painter.paint(Part::Frame, "│");
        let line = |cells: Vec<String>| format!("{bar} {} {bar}", cells.join(&format!(" {bar} ")));

        let mut lines = Vec::new();
        let title = fit(&format!("■ {}", self.title), total_width);
        let room = total_width.saturating_sub(display_width(&title).saturating_add(2));
        let mut heading = painter.paint(Part::Heading, &title);
        if !self.caption.is_empty() && room > 0 {
            heading.push_str("  ");
            heading.push_str(&painter.paint(Part::Caption, &fit(&self.caption, room)));
        }
        lines.push(heading);
        lines.push(border("╭", "┬", "╮"));
        let headers: Vec<String> = self
            .columns
            .iter()
            .zip(&widths)
            .map(|(column, width)| {
                let text = pad(&fit(&column.header, *width), *width, column.align);
                painter.paint(Part::Header, &text)
            })
            .collect();
        lines.push(line(headers));
        lines.push(border("├", "┼", "┤"));
        let empty = Cell::plain("");
        let mut rendered: Vec<Vec<Vec<String>>> = Vec::new();
        for row in &self.rows {
            let pieces: Vec<Vec<String>> = self
                .columns
                .iter()
                .zip(&widths)
                .enumerate()
                .map(|(index, (column, width))| {
                    let text = row.get(index).map_or("", |cell| cell.text.as_str());
                    if column.wrap {
                        wrap(text, *width)
                    } else {
                        vec![fit(&text.replace('\n', " "), *width)]
                    }
                })
                .collect();
            rendered.push(pieces);
        }
        let divided = rendered
            .iter()
            .any(|pieces| pieces.iter().any(|piece| piece.len() > 1));
        for (row_index, (row, pieces)) in self.rows.iter().zip(&rendered).enumerate() {
            if divided && row_index > 0 {
                lines.push(border("├", "┼", "┤"));
            }
            let height = pieces.iter().map(Vec::len).max().unwrap_or(1).max(1);
            for line_index in 0..height {
                let cells: Vec<String> = self
                    .columns
                    .iter()
                    .zip(&widths)
                    .enumerate()
                    .map(|(index, (column, width))| {
                        let cell = row.get(index).unwrap_or(&empty);
                        let text = pieces
                            .get(index)
                            .and_then(|piece| piece.get(line_index))
                            .map_or("", String::as_str);
                        let padded = pad(text, *width, column.align);
                        if text.is_empty() {
                            padded
                        } else {
                            painter.paint(Part::Cell(cell), &padded)
                        }
                    })
                    .collect();
                lines.push(line(cells));
            }
        }
        lines.push(border("╰", "┴", "╯"));
        if let Some(footer) = &self.footer {
            lines.push(painter.paint(Part::Footer, &fit(&format!("  {footer}"), total_width)));
        }
        lines
    }
}

pub enum Part<'a> {
    Frame,
    Heading,
    Caption,
    Header,
    Footer,
    Cell(&'a Cell),
}

pub trait Painter {
    fn paint(&self, part: Part<'_>, text: &str) -> String;
}

struct AnsiPainter {
    colour: bool,
}

impl Painter for AnsiPainter {
    fn paint(&self, part: Part<'_>, text: &str) -> String {
        let tone = match part {
            Part::Frame | Part::Caption | Part::Footer => Tone::Dim,
            Part::Heading => Tone::Accent,
            Part::Header => Tone::Bold,
            Part::Cell(cell) => cell.tone,
        };
        paint(self.colour, tone, text)
    }
}

pub fn wrap(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut current = String::new();
        let mut used = 0usize;
        for word in paragraph.split(' ') {
            let mut word = word.to_owned();
            loop {
                let size = display_width(&word);
                let gap = usize::from(used > 0);
                if used.saturating_add(gap).saturating_add(size) <= width {
                    if gap == 1 {
                        current.push(' ');
                    }
                    current.push_str(&word);
                    used = used.saturating_add(gap).saturating_add(size);
                    break;
                }
                if used > 0 {
                    lines.push(std::mem::take(&mut current));
                    used = 0;
                    continue;
                }
                let mut head = String::new();
                let mut taken = 0usize;
                let mut rest = String::new();
                for ch in word.chars() {
                    let next = taken.saturating_add(char_width(ch));
                    if next > width || !rest.is_empty() {
                        rest.push(ch);
                    } else {
                        head.push(ch);
                        taken = next;
                    }
                }
                if head.is_empty() {
                    break;
                }
                lines.push(head);
                word = rest;
                if word.is_empty() {
                    break;
                }
            }
        }
        lines.push(current);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_truncates_by_display_width() {
        assert_eq!(fit("vodleux.com", 20), "vodleux.com");
        assert_eq!(fit("autodiscover.vodleux.com", 10), "autodisco…");
        assert_eq!(display_width("日本"), 4);
        assert_eq!(fit("日本語のタイトル", 5), "日本…");
        assert_eq!(fit("abc", 0), "");
    }

    #[test]
    fn table_fits_the_width_and_keeps_borders_aligned() {
        let mut table = Table::new(
            "Subdomains",
            vec![
                Column::flexible("Host", 8),
                Column::fixed("HTTP").right(),
                Column::flexible("Title", 5),
            ],
        );
        table.push(vec![
            Cell::plain("autodiscover.vodleux.com"),
            Cell::plain("200"),
            Cell::plain("A very long page title that should be shortened"),
        ]);
        table.push(vec![Cell::plain("vodleux.com"), Cell::plain("301")]);
        let lines = table.render(50, false);
        let body: Vec<&String> = lines.iter().skip(1).collect();
        let first = display_width(body.first().unwrap());
        assert!(first <= 50, "{first}");
        for row in &body {
            assert_eq!(display_width(row), first, "{row}");
        }
        assert!(lines.iter().any(|row| row.contains('…')));
    }

    #[test]
    fn optional_columns_are_hidden_before_identifiers_are_cut() {
        let mut table = Table::new(
            "T",
            vec![
                Column::fixed("CVE"),
                Column::flexible("Product", 7),
                Column::fixed("Exploit").optional(1),
                Column::flexible("Hosts", 5).optional(2),
            ],
        );
        table.push(vec![
            Cell::plain("CVE-2026-109618"),
            Cell::plain("Apache HTTP Server"),
            Cell::plain("7"),
            Cell::plain("www.example.test"),
        ]);
        table.footer("more");
        for (width, hidden) in [
            (80, None),
            (47, None),
            (46, Some("Hosts")),
            (38, Some("Exploit, Hosts")),
        ] {
            let lines = table.render(width, false);
            let text = lines.join("\n");
            assert!(text.contains("CVE-2026-109618"), "{text}");
            assert!(
                lines.iter().all(|line| display_width(line) <= width),
                "{text}"
            );
            assert!(text.contains("more"));
            assert_eq!(
                text.contains(&messages::view_hidden_columns("")),
                hidden.is_some(),
                "{width}"
            );
            for name in ["Exploit", "Hosts"] {
                let header = lines.get(2).unwrap().contains(name);
                assert_eq!(header, hidden.is_none_or(|list| !list.contains(name)));
            }
        }
    }

    #[test]
    fn cells_cannot_carry_terminal_escapes() {
        let cell = Cell::plain("evil\u{1b}]0;owned\u{7}title\u{1b}[31m");
        assert!(!cell.text.contains('\u{1b}'));
        let mut table = Table::new("T", vec![Column::flexible("A", 3)]);
        table.push(vec![cell]);
        for line in table.render(40, false) {
            assert!(!line.contains('\u{1b}'));
        }
    }

    #[test]
    fn wrapped_columns_keep_every_character() {
        let lines = wrap(
            "Content-Security-Policy header is missing on the login page",
            12,
        );
        assert!(
            lines.iter().all(|line| display_width(line) <= 12),
            "{lines:?}"
        );
        assert_eq!(
            lines.join(" ").split_whitespace().collect::<String>(),
            "Content-Security-Policyheaderismissingontheloginpage"
        );
        let mut table = Table::new(
            "T",
            vec![Column::flexible("A", 3).wrapped(), Column::fixed("B")],
        );
        table.push(vec![
            Cell::plain("one two three four five six"),
            Cell::plain("x"),
        ]);
        let lines = table.render(20, false);
        let width = display_width(lines.get(1).unwrap());
        assert!(
            lines
                .iter()
                .skip(1)
                .all(|line| display_width(line) == width)
        );
        assert!(lines.len() > 5);
    }

    #[test]
    fn colour_is_only_added_when_enabled() {
        assert_eq!(paint(false, Tone::Bad, "x"), "x");
        assert!(paint(true, Tone::Bad, "x").starts_with('\u{1b}'));
        assert_eq!(paint(true, Tone::Plain, "x"), "x");
    }
}
