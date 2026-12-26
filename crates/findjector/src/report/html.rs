use std::fmt::Write;

use crate::messages;
use crate::terminal::{Painter, Part, Table, Tone, wrap};

use super::model::ScanReport;
use super::{detail, view};

const BANNER: &str = include_str!("../../assets/banner.txt");
const PAGE_WIDTH: usize = 160;

const STYLE: &str = "
:root{color-scheme:dark}
*{box-sizing:border-box}
html,body{margin:0;background:#0a0a0a;color:#e8e8e8}
body{font:12.5px/1.2 ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono','Liberation Mono',monospace}
main{padding:28px 24px 56px;overflow-x:auto}
pre{margin:0;font:inherit;white-space:pre}
.gap{height:1.2em}
b{font-weight:700;color:#fff}
.d{color:#7d7d7d}
a{color:inherit;text-decoration:underline;text-decoration-color:#7d7d7d;text-underline-offset:2px}
a:hover{text-decoration-color:#e8e8e8}
.ok{color:#3fd47a}.low{color:#5cc8e6}.medium{color:#f0c24f}.high{color:#ff6464}.crit{color:#ff6464;font-weight:700}
details{margin:0}
summary{cursor:pointer;list-style:none;white-space:pre}
summary::-webkit-details-marker{display:none}
summary .open{display:none}
details[open] summary .open{display:inline}
details[open] summary .closed{display:none}
summary:hover b{text-decoration:underline}
";

pub fn escape(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            _ => output.push(ch),
        }
    }
    output
}

fn signal_class(tone: Tone) -> &'static str {
    match tone {
        Tone::Good | Tone::Accent => "ok",
        Tone::Info => "low",
        Tone::Warn => "medium",
        Tone::Bad => "high",
        Tone::Critical => "crit",
        Tone::Dim => "d",
        Tone::Plain | Tone::Bold => "",
    }
}

fn wrap_span(class: &str, text: &str) -> String {
    if class.is_empty() || text.is_empty() {
        text.to_owned()
    } else {
        format!("<span class=\"{class}\">{text}</span>")
    }
}

struct HtmlPainter;

impl Painter for HtmlPainter {
    fn paint(&self, part: Part<'_>, text: &str) -> String {
        match part {
            Part::Frame | Part::Caption | Part::Footer => wrap_span("d", &escape(text)),
            Part::Heading | Part::Header => format!("<b>{}</b>", escape(text)),
            Part::Cell(cell) => {
                let core = text.trim();
                let lead = text.len().saturating_sub(text.trim_start().len());
                let (before, rest) = text.split_at(lead.min(text.len()));
                let after = rest.get(core.len()..).unwrap_or_default();
                let body = match cell.url() {
                    Some(url) if url.starts_with("https://") => format!(
                        "<a href=\"{}\" rel=\"noopener noreferrer\">{}</a>",
                        escape(url),
                        escape(core)
                    ),
                    _ => escape(core),
                };
                let styled = if cell.is_signal() {
                    wrap_span(signal_class(cell.tone()), &body)
                } else {
                    match cell.tone() {
                        Tone::Dim => wrap_span("d", &body),
                        Tone::Bold => format!("<b>{body}</b>"),
                        _ => body,
                    }
                };
                format!("{before}{styled}{after}")
            }
        }
    }
}

fn block(out: &mut String, table: &Table) {
    out.push_str("<pre>");
    for line in table.render_with(PAGE_WIDTH, &HtmlPainter) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str("</pre><div class=\"gap\"></div>");
}

pub fn render(report: &ScanReport) -> String {
    let mut out = String::with_capacity(96 * 1024);
    out.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    out.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">");
    out.push_str("<meta name=\"referrer\" content=\"no-referrer\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    let _ = write!(
        out,
        "<title>{} — {}</title><style>{STYLE}</style></head><body><main>",
        messages::PRODUCT_NAME,
        escape(report.target.as_str())
    );
    let _ = write!(out, "<pre>{}</pre>", escape(BANNER.trim_end()));
    let _ = write!(
        out,
        "<pre><span class=\"d\">{}</span>  {}\n\n<span class=\"medium\">!</span> {}\n<span class=\"d\">›</span> <b>{}</b>  <span class=\"d\">{} → {} · {}{} · {} {}</span></pre><div class=\"gap\"></div>",
        escape(messages::PRODUCT_TAGLINE),
        escape(messages::PRODUCT_URL),
        escape(&wrap(messages::REPORT_DISCLAIMER, PAGE_WIDTH.saturating_sub(2)).join("\n  ")),
        escape(report.target.as_str()),
        escape(&report.started_at),
        escape(&report.finished_at),
        messages::report_duration_seconds(report.duration_seconds),
        report
            .rechecked_at
            .as_deref()
            .map_or_else(String::new, |time| escape(&messages::report_rechecked(
                time
            ))),
        escape(&report.tool.name),
        escape(&report.tool.version)
    );
    for table in view::tables(report, true) {
        block(&mut out, &table);
    }
    let _ = write!(
        out,
        "<pre><b>■ {}</b>  <span class=\"d\">{}</span></pre><div class=\"gap\"></div>",
        messages::REPORT_DETAILS,
        messages::VIEW_DETAILS_HINT
    );
    for address in &report.ports {
        let _ = write!(
            out,
            "<details><summary><span class=\"closed\">▸</span><span class=\"open\">▾</span> <b>{}</b>  <span class=\"d\">{}</span></summary><div class=\"gap\"></div>",
            escape(&address.address),
            escape(&messages::report_address(address))
        );
        for table in detail::address_tables(address) {
            block(&mut out, &table);
        }
        out.push_str("</details>");
    }
    for host in &report.hosts {
        let _ = write!(
            out,
            "<details><summary><span class=\"closed\">▸</span><span class=\"open\">▾</span> <b>{}</b>  {}  <span class=\"d\">· {}</span></summary><div class=\"gap\"></div>",
            escape(host.origin.as_str()),
            wrap_span(
                signal_class(match host.status {
                    200..=299 => Tone::Good,
                    300..=399 => Tone::Info,
                    401 | 403 => Tone::Warn,
                    500..=599 => Tone::Bad,
                    _ => Tone::Dim,
                }),
                &host.status.to_string()
            ),
            messages::report_paths_count(host.content.len())
        );
        for table in detail::host_tables(host) {
            block(&mut out, &table);
        }
        out.push_str("</details>");
    }
    out.push_str("<div class=\"gap\"></div>");
    for table in detail::scan_tables(report) {
        block(&mut out, &table);
    }
    let _ = write!(
        out,
        "<pre class=\"d\">{} · {}</pre></main></body></html>",
        messages::PRODUCT_NAME,
        messages::PRODUCT_URL
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixtures;
    use crate::report::model::RuledOutCve;
    use crate::sanitize::SafeText;

    #[test]
    fn hostile_strings_are_escaped_and_no_script_can_run() {
        let text = render(&fixtures::report_with_services());
        assert!(!text.contains("<script"));
        assert!(text.contains("&lt;script&gt;"));
        assert!(!text.contains("href=\"javascript"));
        assert!(text.contains("default-src 'none'"));
        assert!(!text.contains("http://target.test/\""));
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn escape_covers_attribute_breakouts() {
        assert_eq!(escape("\"'<>&"), "&quot;&#39;&lt;&gt;&amp;");
    }

    #[test]
    fn report_uses_terminal_tables() {
        let text = render(&fixtures::report_with_services());
        assert!(text.contains("╭"));
        assert!(text.contains("■ Overview"));
        assert!(text.contains("<pre>"));
    }

    #[test]
    fn long_lists_of_ruled_out_cves_are_complete() {
        let mut report = fixtures::report();
        let package = report.hosts[0].technologies[0].package.as_mut().unwrap();
        package.ruled_out = (1..=60)
            .map(|number| RuledOutCve {
                cve: SafeText::from_trusted(&format!("CVE-2020-{number:04}")),
                reason: SafeText::from_trusted("Ubuntu 22.04: not affected"),
            })
            .collect();
        let html = render(&report);
        let markdown = crate::report::markdown::render(&report);
        for number in 1..=60 {
            let id = format!("CVE-2020-{number:04}");
            assert!(html.contains(&id) && markdown.contains(&id), "{id}");
        }
    }
}
