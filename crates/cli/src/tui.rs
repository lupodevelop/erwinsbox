//! `--tui`: a full-screen terminal front end (ratatui) over the same chat engine as the line CLI.
//! Unlike the line CLI it can take text back off the screen: vanishing messages disappear on time,
//! sealed messages close 20 s after opening, and the blur box rule masks message text.

use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{self, Event as Term, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Position};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};
use ratatui::Frame;
use tokio::sync::mpsc::UnboundedSender;

use crate::Out;

/// Ctrl-R shows blurred text for this long.
const REVEAL: Duration = Duration::from_secs(5);
const MAX_ROWS: usize = 2000;

pub struct Info {
    pub nick: String,
    pub fp: String,
    pub rules: String,
    pub blur: bool,
}

enum Row {
    Sys(String),
    Warn(String),
    Msg { nick: String, text: String, mine: bool, expires: Option<Instant> },
}

struct St {
    info: Info,
    rows: Vec<Row>,
    members: Vec<(String, String)>,
    emoji: String,
    code: String,
    edit: String,
    reveal: Option<Instant>,
    /// Lines scrolled up from the bottom.
    scroll: u16,
}

/// Runs until the chat engine drops its end of `rx`. Dropping `input` (Ctrl-C) makes it leave.
pub fn run(info: Info, rx: Receiver<Out>, input: UnboundedSender<String>) {
    let mut term = ratatui::init();
    let mut st = St { info, rows: vec![], members: vec![], emoji: String::new(), code: String::new(), edit: String::new(), reveal: None, scroll: 0 };
    let mut input = Some(input);
    'main: loop {
        loop {
            match rx.try_recv() {
                Ok(o) => st.push(o),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break 'main,
            }
        }
        let now = Instant::now();
        st.rows.retain(|r| !matches!(r, Row::Msg { expires: Some(e), .. } if *e <= now));
        let _ = term.draw(|f| st.draw(f, now));
        if !event::poll(Duration::from_millis(100)).unwrap_or(false) {
            continue;
        }
        let Ok(Term::Key(k)) = event::read() else { continue };
        if k.kind != KeyEventKind::Press {
            continue;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            // The engine sees its input close, says bye and returns, which closes rx.
            KeyCode::Char('c' | 'd') if ctrl => input = None,
            KeyCode::Char('r') if ctrl => st.reveal = Some(now + REVEAL),
            KeyCode::Char('u') if ctrl => st.edit.clear(),
            KeyCode::Char(c) if !ctrl => st.edit.push(c),
            KeyCode::Backspace => drop(st.edit.pop()),
            KeyCode::Esc => st.edit.clear(),
            KeyCode::PageUp => st.scroll = st.scroll.saturating_add(10),
            KeyCode::PageDown => st.scroll = st.scroll.saturating_sub(10),
            KeyCode::Enter => {
                let l = std::mem::take(&mut st.edit);
                if let Some(tx) = &input {
                    let _ = tx.send(l);
                }
                st.scroll = 0;
            }
            _ => {}
        }
    }
    ratatui::restore();
}

impl St {
    fn push(&mut self, o: Out) {
        match o {
            Out::Line(l) if l.starts_with('!') => self.rows.push(Row::Warn(l)),
            Out::Line(l) => self.rows.push(Row::Sys(l)),
            Out::Msg { nick, text, ttl, mine } => {
                let expires = (ttl > 0).then(|| Instant::now() + Duration::from_secs(ttl as u64));
                self.rows.push(Row::Msg { nick, text, mine, expires });
            }
            Out::Members { list, emoji, code } => (self.members, self.emoji, self.code) = (list, emoji, code),
        }
        if self.rows.len() > MAX_ROWS {
            self.rows.drain(..self.rows.len() - MAX_ROWS);
        }
    }

    fn draw(&self, f: &mut Frame, now: Instant) {
        let [main, side] = Layout::horizontal([Constraint::Min(30), Constraint::Length(38)]).areas(f.area());
        let [chat, edit] = Layout::vertical([Constraint::Min(3), Constraint::Length(3)]).areas(main);

        let hidden = self.info.blur && self.reveal.is_none_or(|r| r <= now);
        let lines: Vec<Line> = self.rows.iter().map(|r| row_line(r, hidden)).collect();
        let p = Paragraph::new(lines).wrap(Wrap { trim: false });
        let inner_h = chat.height.saturating_sub(2);
        let total = p.line_count(chat.width.saturating_sub(2)) as u16;
        let top = total.saturating_sub(inner_h).saturating_sub(self.scroll);
        let title = if self.scroll > 0 { " Erwin's Box · scrolled " } else { " Erwin's Box " };
        f.render_widget(p.scroll((top, 0)).block(Block::bordered().title(title.bold())), chat);

        // Show the tail of a long draft, cursor at its end.
        let w = edit.width.saturating_sub(3) as usize;
        let n = self.edit.chars().count();
        let shown: String = self.edit.chars().skip(n.saturating_sub(w)).collect();
        let cursor_x = edit.x + 1 + shown.chars().count() as u16;
        f.render_widget(Paragraph::new(shown).block(Block::bordered().title(" Message · Enter to send ")), edit);
        f.set_cursor_position(Position::new(cursor_x, edit.y + 1));

        let h = |s: &str| Line::from(s.to_string().bold());
        let dim = |s: String| Line::from(s.dark_gray());
        let mut side_lines = vec![
            h("Safety code"),
            Line::from(self.emoji.clone()),
            Line::from(self.code.clone().cyan()),
            dim("everyone inside must see the same".into()),
            Line::default(),
            h(&format!("Inside ({})", self.members.len() + 1)),
            Line::from(vec![Span::from(format!("{} ", self.info.nick)).cyan(), Span::from(format!("[{}] you", self.info.fp)).dark_gray()]),
        ];
        side_lines.extend(self.members.iter().map(|(n, fp)| Line::from(vec![Span::from(format!("{n} ")).magenta(), Span::from(format!("[{fp}]")).dark_gray()])));
        side_lines.extend([Line::default(), h("Box rules"), Line::from(self.info.rules.clone()), Line::default(), h("Keys")]);
        if self.info.blur {
            side_lines.push(dim(if hidden { "Ctrl-R  reveal for 5 s".into() } else { "Ctrl-R  revealed".into() }));
        }
        side_lines.extend(["PgUp/PgDn  scroll", "Esc  clear draft", "Ctrl-C  leave the box"].map(|s| dim(s.into())));
        side_lines.extend([Line::default(), h("Commands")]);
        side_lines.extend(["/once text  sealed message", "/open n  open a sealed one", "/send path  send a file", "/files  /save n", "/ttl 30s|5m|1h|1d|off", "/verify  /who  /qr  /quit"].map(|s| dim(s.into())));
        f.render_widget(Paragraph::new(side_lines).wrap(Wrap { trim: false }).block(Block::bordered()), side);
    }
}

fn row_line(r: &Row, hidden: bool) -> Line<'_> {
    match r {
        Row::Sys(s) => Line::from(s.as_str().dark_gray()),
        Row::Warn(s) => Line::from(s.as_str().yellow()),
        Row::Msg { nick, text, mine, expires } => {
            let who = Style::new().add_modifier(Modifier::BOLD).fg(if *mine { Color::Cyan } else { Color::Magenta });
            let body = if hidden { text.chars().map(|c| if c.is_whitespace() { c } else { '░' }).collect() } else { text.clone() };
            let mut spans = vec![Span::styled(format!("{nick}: "), who), Span::from(body)];
            if let Some(e) = expires {
                let left = e.saturating_duration_since(Instant::now()).as_secs() + 1;
                spans.push(Span::from(format!("  ⧗{left}s")).dark_gray());
            }
            Line::from(spans)
        }
    }
}
