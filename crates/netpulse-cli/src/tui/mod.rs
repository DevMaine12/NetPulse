//! Interactive terminal interface.
//!
//! The interface is a live view over the same measurements as the one-shot
//! commands. It never invents data:
//!
//! * local state is re-read from the operating system on every refresh,
//! * DNS queries and the diagnostics suite run on worker threads so that no
//!   probe blocks the keyboard,
//! * a check that is still running is shown as running, with the time of the
//!   previous result,
//! * terminal state (raw mode, alternate screen, cursor) is restored on normal
//!   exit, on an error and on a panic.

use std::io::{self, Stdout};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::style::ResetColor;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table, Tabs, Wrap};
use ratatui::{Frame, Terminal};

use netpulse_core::Result;
use netpulse_core::diagnostics::{self, CheckStatus, DiagnosticOptions, DiagnosticReport};
use netpulse_core::dns::{DnsOutcome, QueryType, Resolver};
use netpulse_core::error::CoreError;
use netpulse_core::interfaces::{self, Interface, Route};
use netpulse_core::status::{self, NetworkStatus};

use crate::commands::{Context, address_with_prefix, speed_text};

/// Tab titles, in display order.
const TABS: [&str; 5] = ["Overview", "Interfaces", "Routes", "DNS", "Diagnostics"];

/// Maximum time the event loop waits for a key before it redraws.
const TICK: Duration = Duration::from_millis(150);

type DiagnosticsMessage = std::result::Result<DiagnosticReport, String>;
type DnsMessage = std::result::Result<Vec<DnsOutcome>, String>;

/// Values copied from the configuration once, so the workers never touch the
/// configuration file from another thread.
#[derive(Debug, Clone)]
struct Settings {
    target: String,
    port: u16,
    probe_count: u16,
    probe_timeout: Duration,
    dns_timeout: Duration,
    connect_timeout: Duration,
    refresh: Duration,
}

impl Settings {
    fn from_context(context: &Context) -> Self {
        Self {
            target: context.config.diagnostics.target.clone(),
            port: context.config.diagnostics.tcp_port,
            probe_count: context.config.ping.count.min(4),
            probe_timeout: context.probe_timeout(),
            dns_timeout: context.dns_timeout(),
            connect_timeout: context.connect_timeout(),
            refresh: Duration::from_millis(context.config.tui.refresh_ms.max(200)),
        }
    }

    fn diagnostic_options(&self) -> DiagnosticOptions {
        let mut options = DiagnosticOptions::new(self.target.clone());
        options.probe_count = self.probe_count;
        options.probe_timeout = self.probe_timeout;
        options.dns_timeout = self.dns_timeout;
        options.connect_timeout = self.connect_timeout;
        options.port = self.port;
        options
    }
}

/// The complete screen state.
struct App {
    tab: usize,
    scroll: u16,
    status: NetworkStatus,
    routes: Vec<Route>,
    routes_error: Option<String>,
    last_refresh: Instant,
    settings: Settings,
    diagnostics: Option<DiagnosticReport>,
    diagnostics_error: Option<String>,
    diagnostics_running: bool,
    diagnostics_rx: Option<Receiver<DiagnosticsMessage>>,
    dns: Option<Vec<DnsOutcome>>,
    dns_error: Option<String>,
    dns_running: bool,
    dns_rx: Option<Receiver<DnsMessage>>,
}

impl App {
    fn new(settings: Settings) -> Self {
        let mut app = Self {
            tab: 0,
            scroll: 0,
            status: status::gather(),
            routes: Vec::new(),
            routes_error: None,
            last_refresh: Instant::now(),
            settings,
            diagnostics: None,
            diagnostics_error: None,
            diagnostics_running: false,
            diagnostics_rx: None,
            dns: None,
            dns_error: None,
            dns_running: false,
            dns_rx: None,
        };
        app.refresh_local();
        app.start_diagnostics();
        app.start_dns();
        app
    }

    /// Re-reads everything that lives in this process's own kernel.
    fn refresh_local(&mut self) {
        self.status = status::gather();
        match netpulse_native::routes() {
            Ok(routes) => {
                self.routes = routes;
                self.routes_error = None;
            }
            Err(error) => {
                self.routes.clear();
                self.routes_error = Some(error.to_string());
            }
        }
    }

    /// Re-reads local state and starts both remote probes.
    fn refresh(&mut self) {
        self.refresh_local();
        self.last_refresh = Instant::now();
        self.start_diagnostics();
        self.start_dns();
    }

    fn start_diagnostics(&mut self) {
        if self.diagnostics_running {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        self.diagnostics_rx = Some(receiver);
        self.diagnostics_running = true;
        let options = self.settings.diagnostic_options();
        thread::spawn(move || {
            let report = diagnostics::run(&options);
            let _ = sender.send(Ok(report));
        });
    }

    fn start_dns(&mut self) {
        if self.dns_running {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        self.dns_rx = Some(receiver);
        self.dns_running = true;
        let target = self.settings.target.clone();
        let timeout = self.settings.dns_timeout;
        thread::spawn(move || {
            let result = query_target(&target, timeout);
            let _ = sender.send(result);
        });
    }

    fn poll(&mut self) {
        let diagnostics = self.diagnostics_rx.as_ref().map(Receiver::try_recv);
        match diagnostics {
            Some(Ok(message)) => {
                self.diagnostics_rx = None;
                self.diagnostics_running = false;
                match message {
                    Ok(report) => {
                        self.diagnostics = Some(report);
                        self.diagnostics_error = None;
                    }
                    Err(error) => self.diagnostics_error = Some(error),
                }
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.diagnostics_rx = None;
                self.diagnostics_running = false;
                self.diagnostics_error = Some("the diagnostics worker stopped".to_string());
            }
            Some(Err(TryRecvError::Empty)) | None => {}
        }

        let dns = self.dns_rx.as_ref().map(Receiver::try_recv);
        match dns {
            Some(Ok(message)) => {
                self.dns_rx = None;
                self.dns_running = false;
                match message {
                    Ok(outcomes) => {
                        self.dns = Some(outcomes);
                        self.dns_error = None;
                    }
                    Err(error) => self.dns_error = Some(error),
                }
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.dns_rx = None;
                self.dns_running = false;
                self.dns_error = Some("the DNS worker stopped".to_string());
            }
            Some(Err(TryRecvError::Empty)) | None => {}
        }
    }

    fn tick(&mut self) {
        if self.last_refresh.elapsed() >= self.settings.refresh
            && !self.diagnostics_running
            && !self.dns_running
        {
            self.refresh();
        }
    }

    fn select_tab(&mut self, tab: usize) {
        self.tab = tab.min(TABS.len() - 1);
        self.scroll = 0;
    }

    /// Returns true when the interface should close.
    fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return true;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return true,
            KeyCode::Char(character @ '1'..='5') => {
                self.select_tab(usize::from(character as u8 - b'1'));
            }
            KeyCode::Tab => self.select_tab((self.tab + 1) % TABS.len()),
            KeyCode::BackTab => self.select_tab((self.tab + TABS.len() - 1) % TABS.len()),
            KeyCode::Down | KeyCode::Char('j') => {
                self.scroll = self.scroll.saturating_add(1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.scroll = self.scroll.saturating_sub(1);
            }
            KeyCode::PageDown => {
                self.scroll = self.scroll.saturating_add(10);
            }
            KeyCode::PageUp => {
                self.scroll = self.scroll.saturating_sub(10);
            }
            KeyCode::Home => self.scroll = 0,
            KeyCode::Char('r') => self.refresh(),
            _ => {}
        }
        false
    }
}

/// Runs A and AAAA lookups through the resolvers the OS reports.
fn query_target(target: &str, timeout: Duration) -> DnsMessage {
    if target.parse::<std::net::IpAddr>().is_ok() {
        return Err(
            "the connectivity target is an IP address; set a name to query DNS".to_string(),
        );
    }
    let (resolver, reason) = Resolver::system(timeout);
    let Some(resolver) = resolver else {
        return Err(reason.unwrap_or_else(|| "no DNS resolver is configured".to_string()));
    };
    let mut outcomes = Vec::with_capacity(2);
    for query_type in [QueryType::A, QueryType::Aaaa] {
        match resolver.query(target, query_type) {
            Ok(outcome) => outcomes.push(outcome),
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(outcomes)
}

/// Restores the terminal when the function returns, including on `?`.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, Show, ResetColor);
    }
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, Show, ResetColor);
        previous(info);
    }));
}

/// Runs the terminal interface and returns its exit code.
pub fn run(context: &Context) -> Result<u8> {
    install_panic_hook();
    enable_raw_mode().map_err(CoreError::Io)?;
    let mut stdout = io::stdout();
    if let Err(error) = execute!(stdout, EnterAlternateScreen, Hide) {
        let _ = disable_raw_mode();
        return Err(CoreError::Io(error));
    }
    let guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(CoreError::Io)?;
    terminal.clear().map_err(CoreError::Io)?;

    let mut app = App::new(Settings::from_context(context));
    let result = event_loop(&mut terminal, &mut app);

    drop(guard);
    let _ = terminal.show_cursor();
    result.map_err(CoreError::Io)?;
    Ok(0)
}

fn event_loop(terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &mut App) -> io::Result<()> {
    loop {
        app.poll();
        app.tick();
        terminal.draw(|frame| draw(frame, app))?;

        if event::poll(TICK)? {
            match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => {
                    if app.handle_key(key) {
                        return Ok(());
                    }
                }
                Event::Resize(_, _) => {}
                _ => {}
            }
        }
    }
}

fn draw(frame: &mut Frame, app: &App) {
    let chunks = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(4),
        Constraint::Length(2),
    ])
    .split(frame.area());

    draw_header(frame, chunks[0], app);
    draw_body(frame, chunks[1], app);
    draw_footer(frame, chunks[2], app);
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(area);

    let system = &app.status.system;
    let identity = Line::from(vec![
        Span::styled(
            " NETPULSE 2.0 ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "  {} · {} {}",
                system.hostname, system.os_name, system.os_version
            ),
            Style::default().fg(Color::DarkGray),
        ),
    ]);
    frame.render_widget(Paragraph::new(identity), chunks[0]);

    let titles: Vec<Line> = TABS
        .iter()
        .map(|title| Line::from(format!(" {title} ")))
        .collect();
    let tabs = Tabs::new(titles)
        .select(app.tab)
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .divider(Span::styled("│", Style::default().fg(Color::DarkGray)));
    frame.render_widget(tabs, chunks[1]);
}

fn draw_body(frame: &mut Frame, area: Rect, app: &App) {
    let title = TABS[app.tab];
    let block = Block::bordered()
        .title(Line::from(Span::styled(
            format!(" {title} "),
            Style::default().fg(Color::Cyan),
        )))
        .border_style(Style::default().fg(Color::DarkGray));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    match app.tab {
        0 => draw_overview(frame, inner, app),
        1 => draw_interfaces(frame, inner, app),
        2 => draw_routes(frame, inner, app),
        3 => draw_dns(frame, inner, app),
        _ => draw_diagnostics(frame, inner, app),
    }
}

fn draw_overview(frame: &mut Frame, area: Rect, app: &App) {
    let status = &app.status;
    let mut lines: Vec<Line> = Vec::new();
    push_section(&mut lines, "System");
    lines.push(field("Host", &status.system.hostname));
    lines.push(field("Operating system", &status.system.os_name));
    lines.push(field("Version", &status.system.os_version));
    lines.push(field("Architecture", &status.system.arch));
    lines.push(field("Collected", &status.collected_at));

    push_section(&mut lines, "Primary link");
    match status.primary_interface() {
        Some(interface) => {
            lines.push(field(
                "Interface",
                format!("{} (index {})", interface.display_name(), interface.index),
            ));
            let addresses: Vec<String> = interface
                .addresses
                .iter()
                .map(address_with_prefix)
                .collect();
            lines.push(field(
                "Addresses",
                if addresses.is_empty() {
                    "none reported".to_string()
                } else {
                    addresses.join(", ")
                },
            ));
            lines.push(field("Link state", link_state_span(interface)));
            lines.push(field("Speed", speed_text(interface.speed_bps)));
            lines.push(field(
                "MTU",
                interface
                    .mtu
                    .map(|mtu| format!("{mtu} bytes"))
                    .unwrap_or_else(|| "not reported".to_string()),
            ));
            if let Some(mac) = interface.mac {
                lines.push(field("MAC", mac.to_string()));
            }
        }
        None => lines.push(warning("no interface is available")),
    }

    push_section(&mut lines, "Default gateway");
    if status.default_routes.is_empty() {
        lines.push(warning("no default route is configured or readable"));
    } else {
        for route in &status.default_routes {
            let via = route
                .interface_name
                .clone()
                .or_else(|| {
                    status
                        .snapshot
                        .interfaces
                        .iter()
                        .find(|interface| interface.index == route.interface_index)
                        .map(|interface| interface.display_name().to_string())
                })
                .unwrap_or_else(|| format!("interface {}", route.interface_index));
            lines.push(field(
                "Gateway",
                format!("{} via {via} (metric {})", route.gateway, route.metric),
            ));
        }
    }

    push_section(&mut lines, "Resolvers");
    if status.dns_servers.is_empty() {
        lines.push(warning("no resolver is configured or readable"));
    } else {
        for server in &status.dns_servers {
            lines.push(field("Server", server.to_string()));
        }
    }

    push_section(&mut lines, "Inventory");
    lines.push(field(
        "Interfaces",
        format!(
            "{} reported, {} up with an address",
            status.snapshot.interfaces.len(),
            status.operational_interfaces().len()
        ),
    ));

    let warnings = status.warnings();
    if !warnings.is_empty() {
        push_section(&mut lines, "Warnings");
        for text in warnings {
            lines.push(warning(text));
        }
    }

    let paragraph = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .scroll((app.scroll, 0));
    frame.render_widget(paragraph, area);
}

fn draw_interfaces(frame: &mut Frame, area: Rect, app: &App) {
    let interfaces = &app.status.snapshot.interfaces;
    if interfaces.is_empty() {
        frame.render_widget(
            Paragraph::new(warning("the interface table is empty or unavailable")),
            area,
        );
        return;
    }

    let mut rows: Vec<Row> = Vec::with_capacity(interfaces.len());
    for interface in interfaces {
        let addresses: Vec<String> = interface
            .addresses
            .iter()
            .map(address_with_prefix)
            .collect();
        rows.push(Row::new(vec![
            Cell::from(interface.index.to_string()),
            Cell::from(interface.display_name().to_string()),
            Cell::from(interfaces::interface_type_name(interface.if_type)),
            Cell::from(interface.link_state.as_str()).style(link_state_style(interface)),
            Cell::from(if addresses.is_empty() {
                "—".to_string()
            } else {
                addresses.join(", ")
            }),
            Cell::from(speed_text(interface.speed_bps)),
        ]));
    }

    let header = Row::new(vec![
        "#",
        "Interface",
        "Type",
        "State",
        "Addresses",
        "Speed",
    ])
    .style(
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    let available = usize::from(area.height.saturating_sub(2)).max(1);
    let offset = (usize::from(app.scroll)).min(rows.len().saturating_sub(1));
    let visible: Vec<Row> = rows.into_iter().skip(offset).take(available).collect();

    let table = Table::new(
        visible,
        [
            Constraint::Length(4),
            Constraint::Min(12),
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Min(16),
            Constraint::Length(10),
        ],
    )
    .header(header)
    .column_spacing(1)
    .style(Style::default().fg(Color::Gray));
    frame.render_widget(table, area);
}

fn draw_routes(frame: &mut Frame, area: Rect, app: &App) {
    if let Some(error) = &app.routes_error {
        frame.render_widget(
            Paragraph::new(warning(format!(
                "the route table is not available: {error}"
            )))
            .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    if app.routes.is_empty() {
        frame.render_widget(Paragraph::new(warning("the route table is empty")), area);
        return;
    }

    let mut rows: Vec<Row> = Vec::with_capacity(app.routes.len());
    for route in &app.routes {
        let interface = route
            .interface_name
            .clone()
            .or_else(|| {
                app.status
                    .snapshot
                    .interfaces
                    .iter()
                    .find(|interface| interface.index == route.interface_index)
                    .map(|interface| interface.display_name().to_string())
            })
            .unwrap_or_else(|| format!("index {}", route.interface_index));
        let destination = format!("{}/{}", route.destination, route.prefix_len);
        let destination_cell = if route.is_default() {
            Cell::from(destination).style(Style::default().fg(Color::Cyan))
        } else {
            Cell::from(destination)
        };
        rows.push(Row::new(vec![
            destination_cell,
            Cell::from(route.gateway.to_string()),
            Cell::from(interface),
            Cell::from(route.metric.to_string()),
        ]));
    }

    let header = Row::new(vec!["Destination", "Gateway", "Interface", "Metric"]).style(
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    let available = usize::from(area.height.saturating_sub(2)).max(1);
    let offset = usize::from(app.scroll).min(rows.len().saturating_sub(1));
    let visible: Vec<Row> = rows.into_iter().skip(offset).take(available).collect();

    let table = Table::new(
        visible,
        [
            Constraint::Min(20),
            Constraint::Min(16),
            Constraint::Min(14),
            Constraint::Length(8),
        ],
    )
    .header(header)
    .column_spacing(1)
    .style(Style::default().fg(Color::Gray));
    frame.render_widget(table, area);
}

fn draw_dns(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(field("Target", &app.settings.target));
    lines.push(field(
        "State",
        if app.dns_running {
            "querying the system resolver…".to_string()
        } else {
            "last result below".to_string()
        },
    ));
    lines.push(Line::default());

    if let Some(error) = &app.dns_error {
        lines.push(warning(error.clone()));
    }
    match &app.dns {
        Some(outcomes) if !outcomes.is_empty() => {
            for outcome in outcomes {
                let server = outcome
                    .server
                    .map(|server| server.to_string())
                    .unwrap_or_else(|| "no server answered".to_string());
                let code = outcome
                    .response_code
                    .map(|code| code.as_str().to_string())
                    .unwrap_or_else(|| "no response".to_string());
                let tone = if outcome.is_success() {
                    Color::Green
                } else {
                    Color::Yellow
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("  {}", outcome.query_type.label()),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("  "),
                    Span::styled(
                        format!("{:.1} ms", outcome.duration.as_secs_f64() * 1_000.0),
                        Style::default().fg(Color::Gray),
                    ),
                    Span::raw("  "),
                    Span::raw(server),
                    Span::raw("  "),
                    Span::styled(code, Style::default().fg(tone)),
                ]));
                if let Some(failure) = &outcome.failure {
                    lines.push(Line::from(Span::styled(
                        format!("    {}", failure.summary()),
                        Style::default().fg(Color::Yellow),
                    )));
                }
                for answer in &outcome.answers {
                    lines.push(Line::from(vec![
                        Span::raw("    "),
                        Span::styled(
                            answer.data.type_label().to_string(),
                            Style::default().fg(Color::Cyan),
                        ),
                        Span::raw("  "),
                        Span::raw(answer.data.text()),
                        Span::styled(
                            format!("  ttl {}", answer.ttl),
                            Style::default().fg(Color::DarkGray),
                        ),
                    ]));
                }
                if !outcome.is_success() && outcome.answers.is_empty() {
                    lines.push(Line::from(Span::styled(
                        "    no record was returned",
                        Style::default().fg(Color::DarkGray),
                    )));
                }
                lines.push(Line::default());
            }
            lines.push(Line::from(Span::styled(
                "  NetPulse sends the UDP queries itself, so the resolver and the round trip time are measured, not inferred.",
                Style::default().fg(Color::DarkGray),
            )));
        }
        Some(_) => lines.push(warning("the lookup returned no outcome")),
        None if app.dns_running => lines.push(Line::from(Span::styled(
            "  waiting for the resolver…",
            Style::default().fg(Color::DarkGray),
        ))),
        None => lines.push(warning("no DNS result yet")),
    }

    let paragraph = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .scroll((app.scroll, 0));
    frame.render_widget(paragraph, area);
}

fn draw_diagnostics(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(field("Target", &app.settings.target));
    lines.push(field(
        "State",
        if app.diagnostics_running {
            "running the checks…".to_string()
        } else {
            "last result below".to_string()
        },
    ));
    lines.push(Line::default());

    if let Some(error) = &app.diagnostics_error {
        lines.push(warning(error.clone()));
    }

    match &app.diagnostics {
        Some(report) => {
            lines.push(Line::from(vec![
                Span::styled("  overall  ", Style::default().fg(Color::DarkGray)),
                status_badge(report.overall),
                Span::raw("  "),
                Span::raw(report.summary()),
            ]));
            lines.push(field("Generated", &report.generated_at));
            lines.push(Line::default());
            for check in &report.checks {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    status_badge(check.status),
                    Span::raw(" "),
                    Span::styled(
                        check.name.clone(),
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                ]));
                lines.push(Line::from(vec![
                    Span::raw("          "),
                    Span::raw(check.summary.clone()),
                ]));
                for (key, value) in &check.details {
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("          {key:<22}"),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::raw(value.clone()),
                    ]));
                }
                if let Some(suggestion) = &check.suggestion {
                    lines.push(Line::from(Span::styled(
                        format!("          → {suggestion}"),
                        Style::default().fg(Color::Cyan),
                    )));
                }
                lines.push(Line::default());
            }
            for note in &report.notes {
                lines.push(Line::from(Span::styled(
                    format!("  {note}"),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
        None if app.diagnostics_running => lines.push(Line::from(Span::styled(
            "  waiting for the first result…",
            Style::default().fg(Color::DarkGray),
        ))),
        None => lines.push(warning("no diagnostics result yet")),
    }

    let paragraph = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .scroll((app.scroll, 0));
    frame.render_widget(paragraph, area);
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(area);

    let keys = Line::from(vec![
        Span::styled(" q ", Style::default().fg(Color::Cyan)),
        Span::styled("quit", Style::default().fg(Color::DarkGray)),
        Span::styled("  1-5 / Tab ", Style::default().fg(Color::Cyan)),
        Span::styled("switch", Style::default().fg(Color::DarkGray)),
        Span::styled("  ↑↓ / jk ", Style::default().fg(Color::Cyan)),
        Span::styled("scroll", Style::default().fg(Color::DarkGray)),
        Span::styled("  PgUp/PgDn ", Style::default().fg(Color::Cyan)),
        Span::styled("page", Style::default().fg(Color::DarkGray)),
        Span::styled("  r ", Style::default().fg(Color::Cyan)),
        Span::styled("refresh", Style::default().fg(Color::DarkGray)),
    ]);
    frame.render_widget(Paragraph::new(keys), chunks[0]);

    let mut state = vec![
        format!("refreshed {} ago", age(app.last_refresh.elapsed())),
        format!("target {}:{}", app.settings.target, app.settings.port),
        format!("auto refresh {}s", app.settings.refresh.as_secs()),
    ];
    if app.diagnostics_running {
        state.push("diagnostics running".to_string());
    }
    if app.dns_running {
        state.push("DNS running".to_string());
    }
    let status = Line::from(Span::styled(
        format!(" {}", state.join(" · ")),
        Style::default().fg(Color::DarkGray),
    ));
    frame.render_widget(Paragraph::new(status), chunks[1]);
}

fn push_section(lines: &mut Vec<Line>, title: &str) {
    lines.push(Line::default());
    lines.push(Line::from(Span::styled(
        format!(" {title}"),
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )));
}

fn field(label: &str, value: impl Into<LineValue>) -> Line<'static> {
    Line::from(vec![
        Span::raw("  "),
        Span::styled(format!("{label:<18}"), Style::default().fg(Color::DarkGray)),
        value.into().into_span(),
    ])
}

/// A value in a two-column line: plain text or a pre-styled span.
enum LineValue {
    Text(String),
    Styled(Span<'static>),
}

impl LineValue {
    fn into_span(self) -> Span<'static> {
        match self {
            Self::Text(text) => Span::raw(text),
            Self::Styled(span) => span,
        }
    }
}

impl From<String> for LineValue {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<&str> for LineValue {
    fn from(text: &str) -> Self {
        Self::Text(text.to_string())
    }
}

impl From<&String> for LineValue {
    fn from(text: &String) -> Self {
        Self::Text(text.clone())
    }
}

impl From<Span<'static>> for LineValue {
    fn from(span: Span<'static>) -> Self {
        Self::Styled(span)
    }
}

fn warning(text: impl Into<String>) -> Line<'static> {
    Line::from(vec![
        Span::raw("  "),
        Span::styled("! ", Style::default().fg(Color::Yellow)),
        Span::styled(text.into(), Style::default().fg(Color::Yellow)),
    ])
}

fn link_state_span(interface: &Interface) -> Span<'static> {
    let text = format!(
        "{} ({})",
        interface.link_state.as_str(),
        if interface.admin_up == Some(false) {
            "administratively disabled"
        } else if interface.has_carrier == Some(false) {
            "no carrier"
        } else {
            "reported by the OS"
        }
    );
    Span::styled(text, link_state_style(interface))
}

fn link_state_style(interface: &Interface) -> Style {
    if interface.link_state.is_up() {
        Style::default().fg(Color::Green)
    } else {
        Style::default().fg(Color::Red)
    }
}

fn status_badge(status: CheckStatus) -> Span<'static> {
    let (label, color) = match status {
        CheckStatus::Pass => ("PASS", Color::Green),
        CheckStatus::Warning => ("WARN", Color::Yellow),
        CheckStatus::Failed => ("FAIL", Color::Red),
        CheckStatus::NotAvailable => ("N/A ", Color::DarkGray),
    };
    Span::styled(
        format!("[ {label} ]"),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    )
}

fn age(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3_600 {
        format!("{}m {}s", seconds / 60, seconds % 60)
    } else {
        format!("{}h {}m", seconds / 3_600, (seconds % 3_600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_come_from_the_configuration() {
        let config = netpulse_core::config::Config::default();
        assert_eq!(config.diagnostics.target, "example.com");
        assert_eq!(config.diagnostics.tcp_port, 443);
        assert_eq!(config.ping.count, 4);
    }

    #[test]
    fn age_is_compact() {
        assert_eq!(age(Duration::from_secs(5)), "5s");
        assert_eq!(age(Duration::from_secs(65)), "1m 5s");
        assert_eq!(age(Duration::from_secs(3_700)), "1h 1m");
    }

    #[test]
    fn tab_selection_is_clamped() {
        let settings = Settings {
            target: "example.com".to_string(),
            port: 443,
            probe_count: 3,
            probe_timeout: Duration::from_millis(1_000),
            dns_timeout: Duration::from_millis(3_000),
            connect_timeout: Duration::from_millis(3_000),
            refresh: Duration::from_secs(5),
        };
        let mut app = App {
            tab: 0,
            scroll: 3,
            status: status::gather(),
            routes: Vec::new(),
            routes_error: None,
            last_refresh: Instant::now(),
            settings,
            diagnostics: None,
            diagnostics_error: None,
            diagnostics_running: false,
            diagnostics_rx: None,
            dns: None,
            dns_error: None,
            dns_running: false,
            dns_rx: None,
        };
        app.select_tab(9);
        assert_eq!(app.tab, TABS.len() - 1);
        assert_eq!(app.scroll, 0);
    }
}
