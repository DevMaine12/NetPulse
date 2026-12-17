//! Terminal presentation: colour, headings and width aware tables.
//!
//! Colour is opt-out at three levels: the `--no-color` flag, the `NO_COLOR`
//! environment variable and the configuration file. When colour is disabled the
//! output contains no escape sequences at all, so it can be redirected to a file
//! or read by a script.
//!
//! Tables are sized from the real terminal width. Columns shrink before any
//! content is dropped; a cell that still does not fit is cut with an ellipsis.
//! A missing or redirected terminal is treated as 80 columns.

use std::fmt;

/// Small palette used by the text output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Default foreground.
    Plain,
    /// Healthy or successful measurement.
    Green,
    /// Degraded or uncertain measurement.
    Yellow,
    /// Failed measurement.
    Red,
    /// Section headings and identities.
    Cyan,
    /// Secondary information.
    Gray,
}

impl Tone {
    fn code(self) -> &'static str {
        match self {
            Self::Plain => "0",
            Self::Green => "32",
            Self::Yellow => "33",
            Self::Red => "31",
            Self::Cyan => "36",
            Self::Gray => "90",
        }
    }
}

/// Preferred table alignment for one column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    /// Left aligned text.
    Left,
    /// Right aligned numbers.
    Right,
}

/// A renderer for one command run.
#[derive(Debug, Clone)]
pub struct Theme {
    enabled: bool,
    width: usize,
}

impl Theme {
    /// Builds a renderer. When `enabled` is false every method returns plain
    /// text, including [`Theme::table`].
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            width: terminal_width(),
        }
    }

    /// Paints text in a tone, or returns it unchanged when colour is off.
    pub fn paint(&self, tone: Tone, text: impl fmt::Display) -> String {
        if self.enabled {
            format!("\x1b[{}m{text}\x1b[0m", tone.code())
        } else {
            text.to_string()
        }
    }

    /// Bold text.
    pub fn bold(&self, text: impl fmt::Display) -> String {
        if self.enabled {
            format!("\x1b[1m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    /// Dim text.
    pub fn dim(&self, text: impl fmt::Display) -> String {
        if self.enabled {
            format!("\x1b[2m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    /// A section heading with the NetPulse bar glyph.
    pub fn heading(&self, title: impl fmt::Display) -> String {
        format!("\n{} {}", self.paint(Tone::Cyan, "▌"), self.bold(title))
    }

    /// Word wraps text to the terminal width, with a hanging indent.
    pub fn wrap(&self, text: &str, indent: usize) -> String {
        let width = self.width.saturating_sub(indent).max(20);
        let mut lines: Vec<String> = Vec::new();
        let mut current = String::new();
        for word in text.split_whitespace() {
            if current.is_empty() {
                current.push_str(word);
            } else if current.len() + 1 + word.len() <= width {
                current.push(' ');
                current.push_str(word);
            } else {
                lines.push(std::mem::take(&mut current));
                current.push_str(word);
            }
        }
        if !current.is_empty() {
            lines.push(current);
        }
        let pad = " ".repeat(indent);
        lines.join(&format!("\n{pad}"))
    }

    /// Renders a table with a header, two spaces between columns and automatic
    /// width reduction.
    pub fn table(&self, headers: &[&str], rows: &[Vec<String>], align: &[Align]) -> String {
        let columns = headers.len();
        let mut widths: Vec<usize> = Vec::with_capacity(columns);
        for (index, header) in headers.iter().enumerate() {
            let widest = rows
                .iter()
                .map(|row| visible_len(&row[index]))
                .max()
                .unwrap_or(0);
            widths.push(header.len().max(widest));
        }
        let gap = 2usize;
        let minimum = |index: usize| if index == 0 { 4 } else { 8 };
        let total =
            |widths: &[usize]| widths.iter().sum::<usize>() + gap * columns.saturating_sub(1);
        while total(&widths) > self.width
            && widths
                .iter()
                .enumerate()
                .any(|(index, width)| *width > minimum(index))
        {
            let Some((index, _)) = widths
                .iter()
                .enumerate()
                .filter(|(index, width)| **width > minimum(*index))
                .max_by_key(|(_, width)| **width)
            else {
                break;
            };
            widths[index] -= 1;
        }

        let mut out = String::new();
        out.push_str(
            &self.dim(
                headers
                    .iter()
                    .enumerate()
                    .map(|(index, header)| {
                        pad_cell(&header.to_uppercase(), widths[index], Align::Left)
                    })
                    .collect::<Vec<_>>()
                    .join("  "),
            ),
        );
        out.push('\n');
        out.push_str(&self.dim("─".repeat(total(&widths).min(self.width))));
        for row in rows {
            out.push('\n');
            let cells: Vec<String> = row
                .iter()
                .enumerate()
                .map(|(index, cell)| {
                    let alignment = align.get(index).copied().unwrap_or(Align::Left);
                    fit_cell(cell, widths[index], alignment)
                })
                .collect();
            out.push_str(&cells.join("  "));
        }
        out
    }
}

fn terminal_width() -> usize {
    match crossterm::terminal::size() {
        Ok((columns, _)) => usize::from(columns).clamp(40, 240),
        Err(_) => 80,
    }
}

fn pad_cell(text: &str, width: usize, align: Align) -> String {
    let length = visible_len(text);
    if length >= width {
        return text.to_string();
    }
    let padding = " ".repeat(width - length);
    match align {
        Align::Left => format!("{text}{padding}"),
        Align::Right => format!("{padding}{text}"),
    }
}

fn fit_cell(cell: &str, width: usize, align: Align) -> String {
    let trimmed = truncate_visible(cell, width);
    pad_cell(&trimmed, width, align)
}

/// Length of the text without ANSI escape sequences.
pub fn visible_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut length = 0;
    while index < bytes.len() {
        if bytes[index] == 0x1b && index + 1 < bytes.len() && bytes[index + 1] == b'[' {
            index += 2;
            while index < bytes.len() && bytes[index] != b'm' {
                index += 1;
            }
            index += 1;
        } else {
            let character = text[index..].chars().next().expect("valid UTF-8 boundary");
            length += 1;
            index += character.len_utf8();
        }
    }
    length
}

/// Cuts text to a visible width. Escape sequences are copied, and a reset is
/// appended when any were present.
fn truncate_visible(text: &str, width: usize) -> String {
    if visible_len(text) <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut length = 0;
    let mut out = String::new();
    let mut styled = false;
    while index < bytes.len() {
        if bytes[index] == 0x1b && index + 1 < bytes.len() && bytes[index + 1] == b'[' {
            let start = index;
            index += 2;
            while index < bytes.len() && bytes[index] != b'm' {
                index += 1;
            }
            index = (index + 1).min(bytes.len());
            out.push_str(&text[start..index]);
            styled = true;
        } else {
            let character = text[index..].chars().next().expect("valid UTF-8 boundary");
            if length + 1 >= width {
                out.push('…');
                if styled {
                    out.push_str("\x1b[0m");
                }
                return out;
            }
            out.push(character);
            length += 1;
            index += character.len_utf8();
        }
    }
    if styled {
        out.push_str("\x1b[0m");
    }
    out
}

/// The NetPulse wordmark used at the top of long reports.
pub fn wordmark(theme: &Theme) -> String {
    format!(
        "{} {}",
        theme.paint(Tone::Cyan, "gh0$t_bytez"),
        theme.dim("· netpulse 2.0")
    )
}

/// The full banner shown by a bare `netpulse` invocation.
pub fn banner(theme: &Theme) -> String {
    let art = [
        r" ███╗   ██╗███████╗████████╗██████╗ ██╗   ██╗██╗     ███████╗███████╗",
        r" ████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██║   ██║██║     ██╔════╝██╔════╝",
        r" ██╔██╗ ██║█████╗     ██║   ██████╔╝██║   ██║██║     ███████╗█████╗  ",
        r" ██║╚██╗██║██╔══╝     ██║   ██╔═══╝ ██║   ██║██║     ╚════██║██╔══╝  ",
        r" ██║ ╚████║███████╗   ██║   ██║     ╚██████╔╝███████╗███████║███████╗",
        r" ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝      ╚═════╝ ╚══════╝╚══════╝╚══════╝",
    ];
    let mut out = String::new();
    for line in art {
        out.push_str(&theme.paint(Tone::Cyan, line));
        out.push('\n');
    }
    out.push('\n');
    out.push_str(&format!(
        "  {}\n",
        theme.dim("network diagnostics for engineers")
    ));
    out.push_str(&format!("  {}\n", wordmark(theme)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_theme_emits_no_escape_sequences() {
        let theme = Theme::new(false);
        let painted = theme.paint(Tone::Red, "failed");
        assert_eq!(painted, "failed");
        assert_eq!(theme.bold("x"), "x");
        assert!(!painted.contains('\x1b'));
    }

    #[test]
    fn coloured_theme_wraps_and_resets() {
        let theme = Theme::new(true);
        let painted = theme.paint(Tone::Green, "ok");
        assert!(painted.starts_with("\x1b[32m"));
        assert!(painted.ends_with("\x1b[0m"));
    }

    #[test]
    fn visible_length_ignores_ansi() {
        assert_eq!(visible_len("plain"), 5);
        assert_eq!(visible_len("\x1b[31mred\x1b[0m"), 3);
    }

    #[test]
    fn truncation_keeps_the_reset() {
        let cut = truncate_visible("\x1b[31m0123456789\x1b[0m", 4);
        assert!(cut.ends_with("\x1b[0m"));
        assert!(cut.contains('…'));
        assert_eq!(visible_len(&cut), 4);
    }

    #[test]
    fn table_never_exceeds_the_width() {
        let mut theme = Theme::new(false);
        theme.width = 40;
        let rows = vec![vec![
            "a very long interface description".to_string(),
            "192.168.100.254/24 extra".to_string(),
        ]];
        let table = theme.table(&["name", "address"], &rows, &[Align::Left, Align::Left]);
        for line in table.lines() {
            assert!(visible_len(line) <= 40, "line too wide: {line}");
        }
    }
}
