//! Erwin's Box desktop app (Rune UI). Tor runs inside the app: host a box on this device behind a
//! fresh onion address, or join one from an invite link. No browser, no served code, no install.
//!
//! `erwinsbox-app` opens the window; `erwinsbox-app --snap out.png --scene chat` renders headless.

mod net;
#[cfg(unix)]
mod sweep;

use erwinsbox_proto::{Event, Flags, MAX_FILE};
use net::{Cmd, Ev, Mode};
use rune::tok::{self, radius, space, type_};
use rune::{col, el, row, text, text_input, AppSpec, Color, Cx, El, FileDialogOptions, Key, KeyEvent, ScrollSpec, TextEdit, Tx, Waker};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A sealed message stays open this long, then collapses for good.
const OPEN_FOR: f64 = 20.0;
const TTLS: [(u32, &str); 5] = [(0, "keep"), (30, "30 s"), (300, "5 min"), (3600, "1 h"), (86400, "1 day")];

#[derive(PartialEq, Debug)]
enum Screen {
    Lobby,
    Connecting,
    Chat,
}

enum Kind {
    Sys(String),
    Warn(String),
    Msg { nick: String, fp: String, text: String, mine: bool },
    /// View once: no content until the network gives it on the first open, None for good once its window has passed.
    Sealed { nick: String, fp: String, text: Option<String>, file: Option<(String, Vec<u8>)>, opened: Option<f64> },
    SealedSent,
    File { nick: String, fp: String, name: String, data: Vec<u8>, mine: bool },
}

/// Overwrite a string's bytes with zeros (valid UTF-8), then empty it.
fn zero(s: &mut String) {
    unsafe { s.as_bytes_mut() }.fill(0);
    s.clear();
}

impl Kind {
    /// Overwrite what this line holds. Sealed items drop their content; a message keeps its
    /// zeroed text and a file its zeroed bytes until the line itself is dropped.
    fn wipe(&mut self) {
        match self {
            Kind::Sys(m) | Kind::Warn(m) => zero(m),
            Kind::Msg { nick, text, .. } => {
                zero(text);
                zero(nick);
            }
            Kind::Sealed { nick, text, file, .. } => {
                zero(nick);
                if let Some(t) = text.as_mut() {
                    zero(t);
                }
                *text = None;
                if let Some((n, d)) = file.as_mut() {
                    zero(n);
                    d.fill(0);
                }
                *file = None;
            }
            Kind::SealedSent => {}
            Kind::File { nick, name, data, .. } => {
                zero(nick);
                zero(name);
                data.fill(0);
            }
        }
    }
}

struct Line {
    id: u64,
    kind: Kind,
    /// When the line goes. For a received message only a countdown to show: it goes on the network's `Expire`, which counts on its own clock.
    expires: Option<f64>,
    /// The network's name for a received text or file.
    item: Option<String>,
}

struct App {
    screen: Screen,
    nick: TextEdit,
    keyword: TextEdit,
    link: TextEdit,
    composer: TextEdit,
    blur: bool,
    crowd: bool,
    status: String,
    error: String,
    inbox: Arc<Mutex<Vec<Ev>>>,
    waker: Option<Waker>,
    net: Option<net::NetHandle>,
    invite: Option<String>,
    rules: Flags,
    members: Vec<(String, String)>,
    me: String,
    emoji: String,
    code: String,
    lines: Vec<Line>,
    next_id: u64,
    now: f64,
    ttl: usize,
    once: bool,
    hovered: Option<u64>,
    last_esc: f64,
    copied_until: f64,
    /// Join requests waiting for the creator: (id for `Cmd::Admit`, fingerprint).
    knocks: Vec<(String, String)>,
    /// This client opened the box: its leave closes it for everyone.
    hosting: bool,
    /// Counts ended sessions: callbacks that outlive one (file dialogs) carry the value they
    /// started with and do nothing if it changed.
    epoch: u64,
}

fn init() -> App {
    App {
        screen: Screen::Lobby,
        nick: TextEdit::new(""),
        keyword: TextEdit::new("").secure(),
        link: TextEdit::new(""),
        composer: TextEdit::new(""),
        blur: false,
        crowd: false,
        status: String::new(),
        error: String::new(),
        inbox: Arc::default(),
        waker: None,
        net: None,
        invite: None,
        rules: Flags::default(),
        members: vec![],
        me: String::new(),
        emoji: String::new(),
        code: String::new(),
        lines: vec![],
        next_id: 0,
        now: 0.0,
        ttl: 0,
        once: false,
        hovered: None,
        last_esc: -10.0,
        copied_until: 0.0,
        knocks: vec![],
        hosting: false,
        epoch: 0,
    }
}

impl App {
    fn push(&mut self, kind: Kind, ttl: u32) {
        let expires = (ttl > 0).then(|| self.now + ttl as f64);
        self.lines.push(Line { id: self.next_id, kind, expires, item: None });
        self.next_id += 1;
    }

    /// A received text or file. A read-once one shows only its seal until `Revealed`.
    fn show(&mut self, p: Event, item: Option<String>) {
        match p {
            Event::Msg { nick, fp, once: true, .. } | Event::File { nick, fp, once: true, .. } => {
                self.push(Kind::Sealed { nick, fp, text: None, file: None, opened: None }, 0)
            }
            Event::Msg { nick, fp, text, ttl, .. } => self.push(Kind::Msg { nick, fp, text, mine: false }, ttl),
            Event::File { nick, fp, name, data, ttl, .. } => self.push(Kind::File { nick, fp, name, data, mine: false }, ttl),
            Event::Join { nick, .. } => self.push(Kind::Sys(format!("{nick} climbed in. Compare the safety emoji again.")), 0),
            Event::Leave { nick, .. } => self.push(Kind::Sys(format!("{nick} left the box")), 0),
            Event::Gap { nick, missed, .. } => self.push(Kind::Warn(format!("{missed} message(s) from {nick} never arrived")), 0),
            Event::FileStart { nick, name, size, .. } => self.push(Kind::Sys(format!("{nick} is sending {name} ({})…", human(size))), 0),
        }
        if let Some(l) = self.lines.last_mut() {
            l.item = item;
        }
    }

    /// The content of a read-once message, on its first open: it shows for its window, 20 s or its ttl if shorter.
    fn revealed(&mut self, item: &str, p: Event) {
        let now = self.now;
        let Some(l) = self.lines.iter_mut().find(|l| l.item.as_deref() == Some(item)) else { return };
        let (content, ttl) = match p {
            Event::Msg { text, ttl, .. } => ((Some(text), None), ttl),
            Event::File { name, data, ttl, .. } => ((None, Some((name, data))), ttl),
            _ => return,
        };
        if let Kind::Sealed { text, file, opened, .. } = &mut l.kind {
            (*text, *file) = content;
            *opened = Some(now);
            l.expires = Some(now + if ttl > 0 { (ttl as f64).min(OPEN_FOR) } else { OPEN_FOR });
        }
    }

    /// Message `item` reached its deadline: a sealed one is emptied for good, any other line goes.
    fn expire(&mut self, item: &str) {
        let Some(i) = self.lines.iter().position(|l| l.item.as_deref() == Some(item)) else { return };
        self.lines[i].kind.wipe();
        if matches!(self.lines[i].kind, Kind::Sealed { .. }) {
            self.lines[i].expires = None;
            if let Kind::Sealed { opened, .. } = &mut self.lines[i].kind {
                opened.get_or_insert(self.now);
            }
        } else {
            self.lines.remove(i);
        }
    }

    fn start(&mut self, mode: Mode) {
        let inbox = self.inbox.clone();
        let waker = self.waker.clone();
        let keyword = self.keyword.text.clone();
        self.keyword.clear(); // the keyword lives only in the network thread from here on
        self.error.clear();
        self.status = "Sealing…".into();
        self.screen = Screen::Connecting;
        self.hosting = matches!(mode, Mode::Host { .. });
        self.net = Some(net::start(mode, self.nick.text.trim().to_string(), keyword, move |e| {
            inbox.lock().expect("inbox").push(e);
            if let Some(w) = &waker {
                w();
            }
        }));
    }

    fn send(&self, c: Cmd) {
        if let Some(n) = &self.net {
            n.send(c);
        }
    }

    fn apply(&mut self, e: Ev) {
        // An event of a session that already ended finds nothing to change.
        if self.net.is_none() {
            return;
        }
        match e {
            Ev::Diag(..) | Ev::Trace(_) => {}
            Ev::Status(m) => self.status = m,
            Ev::Lost { nick, .. } => self.push(Kind::Warn(format!("Messages from {nick} were lost on the way, and the rest of theirs cannot be read here. Leave and rejoin with the link to read them again.")), 0),
            Ev::Ready { invite, flags } => {
                self.invite = invite;
                self.rules = flags;
                self.screen = Screen::Chat;
                self.push(Kind::Sys("You are in. Compare the safety emoji with everyone, on another channel.".into()), 0);
            }
            Ev::Members { list, emoji, code, me } => {
                self.members = list;
                self.emoji = emoji;
                self.code = code;
                self.me = me;
            }
            Ev::Proto(p) => self.show(p, None),
            Ev::Item(id, p) => self.show(p, Some(id)),
            Ev::Revealed(id, p) => self.revealed(&id, p),
            Ev::Expire(id) => self.expire(&id),
            Ev::Knock { id, fp } => {
                self.push(Kind::Sys(format!("{} knocks · {fp}. Compare the fingerprint with them, then let them in.", net::nick_of(&fp))), 0);
                self.knocks.push((id, fp));
            }
            Ev::Admitted => self.push(Kind::Sys("The creator let you in.".into()), 0),
            Ev::Ended(reason) => self.end_session(match reason {
                "closed" => "The creator closed the box. Nothing was kept.",
                "removed" => "The creator removed you from the box. Nothing was kept.",
                _ => "The box expired: the creator renewed nothing in time. Nothing was kept.",
            }),
            Ev::Failed(m) => self.end_session(&m),
            Ev::Closed => self.end_session("The box is closed. Nothing was kept."),
        }
    }

    /// Everything the session left on this side is destroyed here, whatever ended it.
    fn end_session(&mut self, notice: &str) {
        if let Some(n) = self.net.take() {
            n.end();
        }
        for l in &mut self.lines {
            l.kind.wipe();
        }
        self.lines.clear();
        // The ended session's network thread keeps its handle on the old queue: what it adds
        // from now on goes where nobody reads. What was queued is wiped.
        let old = std::mem::take(&mut self.inbox);
        for e in old.lock().map(|mut q| std::mem::take(&mut *q)).unwrap_or_default() {
            if let Ev::Proto(Event::File { mut data, .. }) | Ev::Item(_, Event::File { mut data, .. }) | Ev::Revealed(_, Event::File { mut data, .. }) = e {
                data.fill(0);
            }
        }
        self.epoch += 1;
        self.invite = None;
        self.rules = Flags::default();
        self.members.clear();
        for t in [&mut self.me, &mut self.emoji, &mut self.code, &mut self.status] {
            zero(t);
        }
        self.composer.clear();
        self.ttl = 0;
        self.once = false;
        self.hovered = None;
        self.copied_until = 0.0;
        self.knocks.clear();
        self.hosting = false;
        self.screen = Screen::Lobby;
        self.error = notice.to_string();
    }

    /// A file chosen in the attach dialog of session `epoch`.
    fn attach_file(&mut self, epoch: u64, path: &Path) {
        if epoch != self.epoch {
            return;
        }
        let Ok(data) = std::fs::read(path) else { return };
        if data.is_empty() || data.len() > MAX_FILE {
            self.push(Kind::Warn("Files must be 1 byte to 5 MB.".into()), 0);
            return;
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mime = match path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() {
            Some("png") => "image/png",
            Some("jpg" | "jpeg") => "image/jpeg",
            Some("gif") => "image/gif",
            Some("webp") => "image/webp",
            _ => "application/octet-stream",
        };
        let (ttl, once) = (TTLS[self.ttl].0, std::mem::take(&mut self.once));
        self.send(Cmd::SendFile { name: name.clone(), mime: mime.into(), data: data.clone(), ttl, once, voice: false });
        let (nick, me) = (self.nick.text.trim().to_string(), self.me.clone());
        self.push(if once { Kind::SealedSent } else { Kind::File { nick, fp: me, name, data, mine: true } }, ttl);
    }

    /// Write received file `id` to `path`. Line ids are never reused, so a dialog opened in an
    /// ended session finds no line. A sealed file is wiped once saved.
    fn save_file(&mut self, id: u64, path: &Path) {
        let Some(l) = self.lines.iter_mut().find(|l| l.id == id) else { return };
        match &mut l.kind {
            Kind::File { data, .. } => {
                let _ = std::fs::write(path, &*data);
            }
            Kind::Sealed { file, .. } => {
                if let Some((_, d)) = file.as_mut() {
                    let _ = std::fs::write(path, &*d);
                    d.fill(0);
                }
                *file = None;
            }
            _ => {}
        }
    }

    fn submit(&mut self) {
        let t = self.composer.text.trim().to_string();
        if t.is_empty() || self.net.is_none() {
            return;
        }
        let (ttl, once) = (TTLS[self.ttl].0, std::mem::take(&mut self.once));
        self.send(Cmd::Send { text: t.clone(), ttl, once });
        self.composer.clear();
        let nick = self.nick.text.trim().to_string();
        let me = self.me.clone();
        self.push(if once { Kind::SealedSent } else { Kind::Msg { nick, fp: me, text: t, mine: true } }, ttl);
    }
}

fn setup(s: &mut App, w: Waker) {
    s.waker = Some(w);
}

/// This member's own lines past their time go. A received message waits for the network's `Expire`. -> whether any went.
fn drop_due(s: &mut App, t: f64) -> bool {
    let before = s.lines.len();
    s.lines.retain(|l| l.item.is_some() || l.expires.is_none_or(|x| x > t));
    s.lines.len() != before
}

/// Network events in, vanishing messages out, and a wake-up for the next deadline.
fn poll(s: &mut App, t: f64, tx: &mut Tx) -> bool {
    s.now = t;
    let evs: Vec<Ev> = std::mem::take(&mut *s.inbox.lock().expect("inbox"));
    let mut changed = !evs.is_empty();
    for e in evs {
        s.apply(e);
    }
    changed |= drop_due(s, t);
    // Countdowns redraw each second until their line goes.
    let next: Option<f64> = s.lines.iter().filter_map(|l| l.expires).filter(|x| *x > t).map(|x| x.min(t + 1.0)).reduce(f64::min);
    if s.copied_until > 0.0 && t >= s.copied_until {
        s.copied_until = 0.0;
        changed = true;
    }
    if let Some(n) = next {
        tx.wake_after(Duration::from_secs_f64((n - t).max(0.05)));
    }
    changed
}

/// Esc twice within 0.6 s: leave, wipe and quit at once.
fn on_key(s: &mut App, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.key != Key::Escape {
        return false;
    }
    if s.now - s.last_esc < 0.6 {
        s.end_session("");
        tx.quit();
    }
    s.last_esc = s.now;
    true
}

fn human(n: usize) -> String {
    if n < 1024 { format!("{n} B") } else if n < 1 << 20 { format!("{} KB", n / 1024) } else { format!("{:.1} MB", n as f64 / 1048576.0) }
}

fn hue(fp: &str) -> Color {
    let h = u16::from_str_radix(fp.get(..4).unwrap_or("0"), 16).unwrap_or(0) % 360;
    rune::oklch(0.78, 0.12, h as f32)
}

fn accent() -> Color {
    rune::oklch(0.74, 0.12, 230.0)
}

fn button(key: impl Into<String>, label: impl Into<String>, primary: bool, t: tok::Theme, f: impl Fn(&mut App, &mut Tx) + 'static) -> El {
    let label = label.into();
    row()
        .key(key.into())
        .role("button")
        .label(label.clone())
        .focusable(true)
        .h(34.0)
        .px(16.0)
        .center()
        .radius(17.0)
        .fill(if primary { accent() } else { t.card })
        .border(1.0, if primary { accent() } else { t.card_border })
        .hover(t.hover)
        .on_press_tx(f)
        .child(text(label).font(type_::TITLE).color(if primary { rune::oklch(0.2, 0.03, 230.0) } else { t.text }))
}

fn field(key: &'static str, edit: &TextEdit, hint: &str, t: tok::Theme, get: fn(&mut App) -> &mut TextEdit) -> El {
    el().key(key).w_full().h(36.0).px(space::S3).radius(radius::MD).fill(t.card).border(1.0, t.card_border).center_y().child(
        text_input(edit, type_::BODY).key(format!("{key}-input")).single_line().w_full().color(t.text).placeholder(hint, t.text_secondary).on_edit(get),
    )
}

fn switch(key: &'static str, label: &'static str, hint: &'static str, on: bool, t: tok::Theme, flip: fn(&mut App)) -> El {
    let knob = el().size(14.0, 14.0).radius(7.0).fill(t.knob).absolute(if on { 16.0 } else { 2.0 }, 2.0).motion(tok::motion::SNAPPY);
    row()
        .key(key)
        .w_full()
        .gap(space::S3)
        .child(
            el().key(format!("{key}-switch")).role("switch").label(label).checked(on).focusable(true).size(32.0, 18.0).radius(9.0)
                .fill(if on { accent() } else { t.control_off }).motion(tok::motion::SNAPPY).on_press(move |s: &mut App| flip(s)).child(knob),
        )
        .child(col().grow(1.0).shrink().gap(2.0)
            .child(text(label).font(type_::TITLE).color(t.text))
            .child(text(hint).font(type_::LABEL).color(t.text_secondary).wrap()))
}

fn logo(size: f32) -> El {
    text("📦").font(rune::TextStyle::new(size, 600.0))
}

fn lobby(s: &App, t: tok::Theme) -> El {
    let busy = s.screen == Screen::Connecting;
    let mut card = col().key("lobby-card").w(400.0).padding(space::S6).gap(space::S3).radius(radius::LG).fill(t.card).border(1.0, t.card_border)
        .child(text("Your name").font(type_::LABEL).color(t.text_secondary))
        .child(field("nick", &s.nick, "schrödinger", t, |s| &mut s.nick))
        .child(text("Keyword (optional)").font(type_::LABEL).color(t.text_secondary))
        .child(field("keyword", &s.keyword, "agree on a real one and a decoy one", t, |s| &mut s.keyword))
        .child(text("Rules for everyone in the box").font(type_::SECTION).color(t.text_secondary))
        .child(switch("blur", "Privacy blur", "Messages stay blurred until pointed at.", s.blur, t, |s| s.blur = !s.blur))
        .child(switch("crowd", "Hide in the crowd", "The relay sees a bucket shared by many boxes. Includes cover traffic.", s.crowd, t, |s| s.crowd = !s.crowd));
    if busy {
        card = card.child(text(s.status.clone()).key("status").font(type_::BODY).color(accent()).wrap());
    } else {
        card = card
            .child(button("host", "Open a box on this device", true, t, |s, _| {
                let flags = Flags { keyword: !s.keyword.text.trim().is_empty(), crowd: s.crowd, cover: true, blur: s.blur, nodes: vec![] };
                s.start(Mode::Host { flags, relay: None });
            }))
            .child(el().w_full().h(1.0).fill(t.separator))
            .child(text("Or paste an invite link").font(type_::LABEL).color(t.text_secondary))
            .child(field("link", &s.link, "http://….onion/#…", t, |s| &mut s.link))
            .child(button("join", "Climb in", false, t, |s, _| {
                let link = s.link.text.trim().to_string();
                if link.is_empty() {
                    s.error = "Paste an invite link first.".into();
                    return;
                }
                s.link.clear();
                s.start(Mode::Join { link });
            }));
        if !s.error.is_empty() {
            card = card.child(text(s.error.clone()).key("error").font(type_::BODY).color(rune::oklch(0.72, 0.16, 25.0)).wrap());
        }
    }
    // Top-aligned with a margin: centring content taller than the window would clip the logo.
    col().key("lobby").w_full().h_full().items_center().py(32.0).gap(16.0).fill(t.bg).scroll(ScrollSpec { stick_bottom: false })
        .child(logo(44.0))
        .child(text("Erwin's Box").font(rune::TextStyle::new(24.0, 600.0)).color(t.text))
        .child(text("Close the lid. Until someone looks inside, nobody knows what is in it.").font(type_::BODY).color(t.text_secondary))
        .child(card)
}

fn sidebar(s: &App, t: tok::Theme) -> El {
    let mut people = col().key("members").gap(space::S2).child(person(&format!("{} (you)", s.nick.text.trim()), &s.me, t));
    for (n, fp) in &s.members {
        people = people.child(person(n, fp, t));
        if s.hosting {
            let fp = fp.clone();
            people = people.child(button(format!("remove-{fp}"), format!("Remove {n}"), false, t, move |s, _| s.send(Cmd::Remove { fp: fp.clone() })));
        }
    }
    let rules = [
        if s.rules.cover || s.rules.crowd { "cover traffic" } else { "no cover traffic" },
        if s.rules.blur { "privacy blur" } else { "no blur" },
    ]
    .join(" · ")
        + if s.rules.crowd { " · in the crowd" } else { "" }
        + if s.rules.keyword { " · keyword" } else { "" };
    let copied = s.copied_until > s.now;
    col().key("side").w(270.0).h_full().padding(16.0).gap(space::S3).fill(rune::oklch(0.16, 0.02, 240.0))
        .child(row().gap(space::S2).center_y().child(logo(20.0)).child(text("Erwin's Box").font(type_::TITLE).color(t.text)))
        .child(col().key("sas").gap(space::S2).padding(space::S3).radius(radius::MD).fill(t.card)
            .child(text("SAFETY CODE").font(type_::SECTION).color(t.text_secondary))
            .child(text(s.emoji.clone()).key("sas-emoji").font(rune::TextStyle::new(20.0, 600.0)).label(format!("Safety emoji {}", s.emoji)))
            .child(text(s.code.clone()).key("sas-code").font(type_::MONO_CAPTION.mono()).color(t.text_secondary))
            .child(text("Compare them on a call. Same for everyone: nobody in the middle.").font(type_::LABEL).color(t.text_secondary).wrap()))
        .child(text("INSIDE THE BOX").font(type_::SECTION).color(t.text_secondary))
        .child(people)
        .child(text("BOX RULES").font(type_::SECTION).color(t.text_secondary))
        .child(text(rules).font(type_::LABEL).color(t.text).wrap())
        .child(el().grow(1.0))
        .child(button("copy", if copied { "Copied (clears in 60 s)" } else { "Copy invite link" }, true, t, |s, tx| {
            if let Some(i) = &s.invite {
                // Kept out of clipboard histories and wiped after a minute.
                tx.copy_secret(i.clone(), Duration::from_secs(60));
                s.copied_until = s.now + 2.0;
            }
        }))
        .child(match s.knocks.first() {
            Some((_, fp)) => button("admit", format!("Let in {}", net::nick_of(fp)), true, t, |s, _| {
                if !s.knocks.is_empty() {
                    let (id, _) = s.knocks.remove(0);
                    s.send(Cmd::Admit { id });
                }
            }),
            None => el(),
        })
        .child(text("Esc twice: leave and wipe at once.").font(type_::LABEL).color(t.text_secondary))
        .child(button("leave", if s.hosting { "Close the box (leave)" } else { "Open the box (leave)" }, false, t, |s, tx| {
            s.end_session("");
            tx.quit();
        }))
}

fn person(nick: &str, fp: &str, t: tok::Theme) -> El {
    col().gap(2.0)
        .child(row().gap(space::S2).center_y().child(el().size(8.0, 8.0).radius(4.0).fill(hue(fp))).child(text(nick.to_string()).font(type_::TITLE).color(t.text)))
        .child(text(fp.to_string()).font(rune::TextStyle::new(10.0, 500.0).mono()).color(t.text_secondary))
}

fn bubble(l: &Line, s: &App, t: tok::Theme) -> El {
    let id = l.id;
    let veiled = s.rules.blur && s.hovered != Some(id);
    let vanish = |e: El| match l.expires {
        Some(x) => e.child(text(format!("vanishes in {}s", (x - s.now).max(0.0).ceil())).font(type_::LABEL).color(t.text_secondary)),
        None => e,
    };
    let shell = |mine: bool| {
        col().key(format!("line-{id}")).gap(4.0).px(space::S3).py(space::S2).radius(radius::MD).max_w(560.0)
            .fill(if mine { rune::oklch(0.3, 0.05, 230.0) } else { t.card }).border(1.0, t.card_border)
            .on_hover_change(move |s: &mut App, inside, _| s.hovered = if inside { Some(id) } else { None })
    };
    let name = |nick: &str, fp: &str| text(nick.to_string()).font(type_::TITLE).color(hue(fp));
    let body = |txt: &str| {
        let b = text(txt.to_string()).font(type_::BODY).color(t.text).wrap();
        if veiled { b.blur(6.0) } else { b }
    };
    let side = |mine: bool, e: El| row().w_full().child(if mine { el().grow(1.0) } else { el() }).child(e);
    match &l.kind {
        Kind::Sys(m) => row().w_full().center().child(text(m.clone()).font(type_::LABEL).color(t.text_secondary).wrap()),
        Kind::Warn(m) => row().w_full().center().child(text(m.clone()).font(type_::LABEL).color(rune::oklch(0.75, 0.15, 40.0)).wrap()),
        Kind::Msg { nick, fp, text: m, mine } => side(*mine, vanish(shell(*mine).child(name(nick, fp)).child(body(m)))),
        Kind::SealedSent => side(true, shell(true).child(text("📦 sealed message sent · each reader can open it once").font(type_::LABEL).color(t.text_secondary))),
        Kind::File { nick, fp, name: n, data, mine } => {
            let label = format!("📎 {n} ({})", human(data.len()));
            let save = button("save", "Save…", false, t, move |_, tx| save(id, tx));
            side(*mine, vanish(shell(*mine).child(name(nick, fp)).child(body(&label)).child(save)))
        }
        Kind::Sealed { nick, fp, text: m, file, opened } => {
            let mut b = shell(false).child(name(nick, fp));
            let gone = || text(format!("gone in {}s", l.expires.map_or(0.0, |x| (x - s.now).max(0.0)).ceil())).font(type_::LABEL).color(accent());
            b = match (opened, m, file) {
                (None, _, _) => b.child(button("open", "📦 Sealed · open once", true, t, move |s, _| {
                    if let Some(item) = s.lines.iter().find(|l| l.id == id).and_then(|l| l.item.clone()) {
                        s.send(Cmd::Reveal { id: item });
                    }
                })),
                (Some(_), Some(m), _) => b.child(text(m.clone()).font(type_::BODY).color(t.text).wrap()).child(gone()),
                (Some(_), None, Some((n, d))) => b.child(text(format!("📎 {n} ({})", human(d.len()))).font(type_::BODY).color(t.text))
                    .child(button("save", "Save… (once)", false, t, move |_, tx| save(id, tx)))
                    .child(gone()),
                _ => b.child(text("looked at · the box is empty now").font(type_::LABEL).color(t.text_secondary)),
            };
            side(false, b)
        }
    }
}

/// Ask where to save received file `id`.
fn save(id: u64, tx: &mut Tx) {
    tx.save_file(FileDialogOptions { title: "Save file".into(), ..Default::default() }, move |s: &mut App, r, _| {
        let Ok(Some(path)) = r else { return };
        s.save_file(id, &path);
    });
}

fn chat(s: &App, t: tok::Theme) -> El {
    let mut log = col().key("log").w_full().gap(space::S2).padding(16.0);
    for l in &s.lines {
        log = log.child(bubble(l, s, t));
    }
    let composer = row().key("composer").w_full().gap(space::S2).padding(space::S3).center_y().fill(t.card)
        .child(button("once", if s.once { "📦 once: on" } else { "📦" }, s.once, t, |s, _| s.once = !s.once))
        .child(button("attach", "📎", false, t, |s, tx| {
            let epoch = s.epoch;
            tx.open_file(FileDialogOptions { title: "Send a file (max 5 MB)".into(), ..Default::default() }, move |s: &mut App, r, _| {
                let Ok(Some(path)) = r else { return };
                s.attach_file(epoch, &path);
            });
        }))
        .child(el().key("composer-field").grow(1.0).h(36.0).px(space::S3).radius(radius::MD).fill(t.bg).border(1.0, t.card_border).center_y()
            .child(text_input(&s.composer, type_::BODY).key("composer-input").single_line().w_full().color(t.text)
                .placeholder("Say something into the box…", t.text_secondary)
                .on_edit(|s: &mut App| &mut s.composer)
                .on_submit(|s: &mut App, _| s.submit())))
        .child(button("ttl", TTLS[s.ttl].1, false, t, |s, _| s.ttl = (s.ttl + 1) % TTLS.len()))
        .child(button("send", "Send", true, t, |s, _| s.submit()));
    let status = format!("box sealed · {} inside{}", s.members.len() + 1, if s.net.is_some() { "" } else { " · closed" });
    row().key("chat").w_full().h_full().fill(t.bg)
        .child(sidebar(s, t))
        .child(col().grow(1.0).h_full().shrink()
            .child(row().key("status").w_full().h(40.0).px(16.0).center_y().fill(t.card)
                .child(text(status).font(type_::LABEL).color(t.text_secondary)))
            .child(log.scroll(ScrollSpec { stick_bottom: true }).grow(1.0).shrink().min_h(0.0))
            .child(composer))
}

fn view(s: &App, _: &mut Cx<App>) -> El {
    let t = tok::theme(true);
    if s.screen == Screen::Chat { chat(s, t) } else { lobby(s, t) }
}

/// Headless scenes for `--snap`: a box mid-conversation, with a sealed message and a file.
fn scene_chat(s: &mut App) {
    s.screen = Screen::Chat;
    s.nick = TextEdit::new("lupo");
    s.me = "8F96 EF34 193D FF5F A6ED BC5E 118A EFAC".into();
    s.members = vec![("gatto".into(), "AD5C 206A A6E3 3ACF 1D49 43DE EE97 F9F4".into())];
    s.emoji = "🐜🐳🏉🌕🐏🌰🌰🐂".into();
    s.code = "40RW-1W25-N2M4-3VNX".into();
    s.rules = Flags { cover: true, blur: false, ..Flags::default() };
    s.invite = Some("http://example.onion/#x".into());
    s.push(Kind::Sys("You are in. Compare the safety emoji with everyone, on another channel.".into()), 0);
    s.push(Kind::Sys("gatto climbed in. Compare the safety emoji again.".into()), 0);
    s.push(Kind::Msg { nick: "gatto".into(), fp: "AD5C".into(), text: "miao, sono dentro 🐱".into(), mine: false }, 0);
    s.push(Kind::Msg { nick: "lupo".into(), fp: "8F96".into(), text: "ciao dalla scatola".into(), mine: true }, 300);
    s.push(Kind::Sealed { nick: "gatto".into(), fp: "AD5C".into(), text: Some("segreto".into()), file: None, opened: None }, 0);
    s.push(Kind::File { nick: "gatto".into(), fp: "AD5C".into(), name: "foto.png".into(), data: vec![0; 48_000], mine: false }, 0);
}

/// The one line the headless mode prints for an event. It names what happened and nothing the
/// session carries: no text, file bytes, names, invite link, safety emoji or error detail.
fn diagnostic(e: &Ev) -> String {
    match e {
        Ev::Status(_) => "status".into(),
        Ev::Ready { .. } => "ready".into(),
        Ev::Members { list, .. } => format!("members: {}", list.len() + 1),
        Ev::Proto(Event::Join { .. }) => "event: join".into(),
        Ev::Proto(Event::Leave { .. }) => "event: leave".into(),
        Ev::Proto(Event::Msg { .. }) => "event: message".into(),
        Ev::Proto(Event::FileStart { .. }) => "event: file start".into(),
        Ev::Proto(Event::File { .. }) => "event: file".into(),
        Ev::Proto(Event::Gap { .. }) => "event: gap".into(),
        Ev::Item(..) => "event: item".into(),
        Ev::Revealed(..) => "event: revealed".into(),
        Ev::Expire(_) => "event: expire".into(),
        Ev::Knock { .. } => "knock".into(),
        Ev::Admitted => "admitted".into(),
        Ev::Lost { .. } => "lost".into(),
        Ev::Ended(r) => format!("ended: {r}"),
        Ev::Diag(w, _) => format!("diag: {w}"),
        Ev::Trace(_) => "trace".into(),
        Ev::Failed(_) => "failed".into(),
        Ev::Closed => "closed".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "SENTINEL-4f9c";

    fn events() -> Vec<Ev> {
        let who = || (SECRET.to_string(), SECRET.to_string());
        vec![
            Ev::Ready { invite: Some(format!("http://{SECRET}.onion/#{SECRET}")), flags: Flags::default() },
            Ev::Members { list: vec![who()], emoji: SECRET.into(), code: SECRET.into(), me: SECRET.into() },
            Ev::Proto(Event::Join { nick: SECRET.into(), fp: SECRET.into() }),
            Ev::Proto(Event::Leave { nick: SECRET.into(), fp: SECRET.into() }),
            Ev::Proto(Event::Msg { nick: SECRET.into(), fp: SECRET.into(), text: SECRET.into(), ttl: 0, once: false }),
            Ev::Proto(Event::FileStart { nick: SECRET.into(), fp: SECRET.into(), name: SECRET.into(), size: 7 }),
            Ev::Proto(Event::File { nick: SECRET.into(), fp: SECRET.into(), name: SECRET.into(), mime: SECRET.into(), data: SECRET.as_bytes().to_vec(), ttl: 0, once: false }),
            Ev::Proto(Event::Gap { nick: SECRET.into(), fp: SECRET.into(), missed: 1 }),
            Ev::Failed(format!("connect to {SECRET} failed")),
            Ev::Status(format!("reaching {SECRET}")),
        ]
    }

    #[test]
    fn diagnostics_carry_no_session_content() {
        for e in events() {
            let line = diagnostic(&e);
            assert!(!line.contains(SECRET), "leaked: {line}");
            let bytes: Vec<String> = SECRET.bytes().map(|b| b.to_string()).collect();
            assert!(!line.contains(&bytes.join(", ")), "leaked as bytes: {line}");
        }
    }

    #[test]
    fn status_and_error_text_is_not_printed() {
        for e in [Ev::Status(SECRET.into()), Ev::Status(format!("connect to {SECRET}.onion failed: refused")), Ev::Failed(SECRET.into())] {
            let line = diagnostic(&e);
            assert!(!line.contains(SECRET), "leaked: {line}");
        }
    }

    #[test]
    fn every_event_has_a_line() {
        for e in events().iter().chain([Ev::Closed, Ev::Status("x".into())].iter()) {
            assert!(!diagnostic(e).is_empty());
        }
    }
    // The lifecycle: what a session leaves in the App, and what may not come back after it.

    use tokio::sync::mpsc;

    /// An App in a live chat that holds the canary everywhere the UI keeps session data.
    fn live() -> (App, mpsc::UnboundedReceiver<Cmd>) {
        let mut a = init();
        let (h, rx) = net::NetHandle::stub();
        a.net = Some(h);
        a.screen = Screen::Connecting;
        a.apply(Ev::Ready { invite: Some(format!("http://{SECRET}.onion/#{SECRET}")), flags: Flags::default() });
        a.apply(Ev::Members { list: vec![(SECRET.into(), SECRET.into())], emoji: SECRET.into(), code: SECRET.into(), me: SECRET.into() });
        let who = || (SECRET.to_string(), SECRET.to_string());
        let (nick, fp) = who();
        a.apply(Ev::Proto(Event::Msg { nick: nick.clone(), fp: fp.clone(), text: SECRET.into(), ttl: 0, once: false }));
        a.apply(Ev::Proto(Event::Msg { nick: nick.clone(), fp: fp.clone(), text: SECRET.into(), ttl: 0, once: true }));
        a.apply(Ev::Proto(Event::File { nick: nick.clone(), fp: fp.clone(), name: SECRET.into(), mime: "x".into(), data: SECRET.as_bytes().to_vec(), ttl: 0, once: false }));
        a.apply(Ev::Proto(Event::File { nick: nick.clone(), fp: fp.clone(), name: SECRET.into(), mime: "x".into(), data: SECRET.as_bytes().to_vec(), ttl: 0, once: true }));
        a.apply(Ev::Proto(Event::Join { nick, fp }));
        a.composer = rune::TextEdit::new(SECRET);
        a.nick = rune::TextEdit::new("me");
        assert_eq!(a.screen, Screen::Chat);
        assert!(holds(&a), "the fixture holds nothing");
        (a, rx)
    }

    /// True if the canary is anywhere in the App's session state.
    fn holds(a: &App) -> bool {
        let has = |t: &str| t.contains(SECRET);
        let bytes = |d: &[u8]| d.windows(SECRET.len()).any(|w| w == SECRET.as_bytes());
        a.lines.iter().any(|l| match &l.kind {
            Kind::Sys(m) | Kind::Warn(m) => has(m),
            Kind::Msg { nick, fp, text, .. } => has(nick) || has(fp) || has(text),
            Kind::Sealed { nick, fp, text, file, .. } => has(nick) || has(fp) || text.as_deref().is_some_and(has) || file.as_ref().is_some_and(|(n, d)| has(n) || bytes(d)),
            Kind::SealedSent => false,
            Kind::File { nick, fp, name, data, .. } => has(nick) || has(fp) || has(name) || bytes(data),
        }) || a.invite.as_deref().is_some_and(has)
            || a.members.iter().any(|(n, f)| has(n) || has(f))
            || has(&a.me) || has(&a.emoji) || has(&a.code) || has(&a.composer.text) || has(&a.status) || has(&a.error)
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("erwinsbox-app-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn assert_ended(a: &App) {
        assert!(!holds(a), "the session's data is still in the app");
        assert!(a.lines.iter().all(|l| matches!(l.kind, Kind::Sys(_) | Kind::Warn(_))) && a.lines.len() <= 1, "old lines are still there");
        assert!(a.invite.is_none() && a.members.is_empty() && a.composer.text.is_empty());
        assert!(a.net.is_none());
        assert_eq!(a.screen, Screen::Lobby);
    }

    #[test]
    fn every_way_a_session_ends_destroys_its_state() {
        type End = fn(&mut App);
        let causes: [(&str, End); 4] = [
            ("the network closed", |a| a.apply(Ev::Closed)),
            ("the network failed", |a| a.apply(Ev::Failed("connection refused".into()))),
            ("the user left", |a| a.end_session("")),
            ("panic exit", |a| a.end_session("")),
        ];
        for (name, end) in causes {
            let (mut a, _rx) = live();
            end(&mut a);
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| assert_ended(&a)));
            assert!(r.is_ok(), "{name}: state survived");
        }
    }

    #[test]
    fn leaving_tells_the_network_thread_and_drops_the_handle() {
        let (mut a, mut rx) = live();
        a.end_session("");
        assert!(matches!(rx.try_recv(), Ok(Cmd::Leave)));
        assert!(a.net.is_none());
    }

    #[test]
    fn a_failure_keeps_its_message_and_the_closing_that_follows_does_not_replace_it() {
        let (mut a, _rx) = live();
        a.apply(Ev::Failed("connection refused".into()));
        a.apply(Ev::Closed);
        assert_eq!(a.error, "connection refused");
        assert_eq!(a.screen, Screen::Lobby);
    }

    #[test]
    fn the_fixed_notice_may_stay_but_no_old_content() {
        let (mut a, _rx) = live();
        a.apply(Ev::Closed);
        assert_eq!(a.error, "The box is closed. Nothing was kept.");
    }

    #[test]
    fn events_of_an_ended_session_change_nothing() {
        let (mut a, _rx) = live();
        let old_inbox = a.inbox.clone();
        a.end_session("");
        a.apply(Ev::Proto(Event::Msg { nick: SECRET.into(), fp: SECRET.into(), text: SECRET.into(), ttl: 0, once: false }));
        a.apply(Ev::Ready { invite: Some(SECRET.into()), flags: Flags::default() });
        a.apply(Ev::Members { list: vec![], emoji: SECRET.into(), code: SECRET.into(), me: SECRET.into() });
        a.apply(Ev::Status(SECRET.into()));
        assert_ended(&a);
        // The ended session's network thread still holds its inbox: what it adds goes nowhere.
        old_inbox.lock().unwrap().push(Ev::Status(SECRET.into()));
        assert!(a.inbox.lock().unwrap().is_empty());
        assert!(!Arc::ptr_eq(&old_inbox, &a.inbox));
    }

    #[test]
    fn a_file_dialog_of_an_ended_session_does_nothing() {
        let (mut a, _rx) = live();
        let d = scratch("dialogs");
        let incoming = d.join("pick.png");
        std::fs::write(&incoming, SECRET).unwrap();
        let (epoch, id) = (a.epoch, a.lines.iter().find(|l| matches!(l.kind, Kind::File { .. })).unwrap().id);
        a.end_session("");
        a.attach_file(epoch, &incoming);
        assert_ended(&a);
        let target = d.join("saved");
        a.save_file(id, &target);
        assert!(!target.exists(), "an ended session's file was written");
        // A later session does not make the old dialogs valid again.
        let (h, _rx2) = net::NetHandle::stub();
        a.net = Some(h);
        a.attach_file(epoch, &incoming);
        a.save_file(id, &target);
        assert!(a.lines.is_empty() && !target.exists(), "a dialog of the old session worked in the new one");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_file_dialog_of_the_current_session_still_works() {
        let (mut a, _rx) = live();
        let d = scratch("current");
        let incoming = d.join("pick.png");
        std::fs::write(&incoming, SECRET).unwrap();
        let before = a.lines.len();
        a.attach_file(a.epoch, &incoming);
        assert_eq!(a.lines.len(), before + 1);
        let id = a.lines.iter().find(|l| matches!(l.kind, Kind::File { .. })).unwrap().id;
        let target = d.join("saved");
        a.save_file(id, &target);
        assert_eq!(std::fs::read(&target).unwrap(), SECRET.as_bytes());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_new_session_works_after_one_ended() {
        let (mut a, _rx) = live();
        a.end_session("");
        let (h, _rx2) = net::NetHandle::stub();
        a.net = Some(h);
        a.apply(Ev::Ready { invite: None, flags: Flags::default() });
        assert_eq!(a.screen, Screen::Chat);
    }

    /// A sender lost past the skip bound is said in the log, with what to do about it.
    #[test]
    fn a_lost_sender_is_said_with_the_way_back() {
        let (mut a, _rx) = live();
        a.apply(Ev::Lost { nick: "gatto".into(), fp: "f".into() });
        assert!(matches!(&a.lines.last().unwrap().kind, Kind::Warn(m) if m.contains("gatto") && m.contains("rejoin")));
    }

    /// A received message goes on the network's `Expire`, not on the UI's clock; a sealed one asks the network on open, shows what `Revealed`
    /// gives, and is emptied for good on its `Expire`.
    #[test]
    fn received_messages_follow_the_networks_reveal_and_expire() {
        let (mut a, mut rx) = live();
        let n = a.lines.len();
        a.apply(Ev::Item("m".into(), Event::Msg { nick: "n".into(), fp: "f".into(), text: SECRET.into(), ttl: 5, once: false }));
        a.apply(Ev::Item("s".into(), Event::File { nick: "n".into(), fp: "f".into(), name: "p".into(), mime: "x".into(), data: vec![], ttl: 0, once: true }));
        assert_eq!(a.lines.len(), n + 2);
        assert!(!drop_due(&mut a, 3600.0) && a.lines.len() == n + 2, "the UI's clock removes no received message");
        assert_eq!(a.lines.last().unwrap().item.as_deref(), Some("s"), "the sealed line keeps the network's name for the open");
        let _ = &mut rx;
        a.apply(Ev::Revealed("s".into(), Event::File { nick: "n".into(), fp: "f".into(), name: "p".into(), mime: "x".into(), data: vec![9; 4], ttl: 0, once: true }));
        assert!(matches!(&a.lines.last().unwrap().kind, Kind::Sealed { file: Some((_, d)), opened: Some(_), .. } if d == &vec![9; 4]));
        a.apply(Ev::Expire("m".into()));
        a.apply(Ev::Expire("s".into()));
        assert_eq!(a.lines.len(), n + 1, "the timed message is gone");
        assert!(matches!(&a.lines.last().unwrap().kind, Kind::Sealed { text: None, file: None, .. }), "the sealed one is empty for good");
    }

    #[test]
    fn wiping_a_line_overwrites_its_bytes() {
        let mut kinds = [
            Kind::File { nick: "n".into(), fp: "f".into(), name: "x".into(), data: vec![7; 16], mine: false },
            Kind::Sealed { nick: "n".into(), fp: "f".into(), text: Some(SECRET.into()), file: Some(("x".into(), vec![7; 16])), opened: None },
            Kind::Msg { nick: "n".into(), fp: "f".into(), text: SECRET.into(), mine: false },
        ];
        for k in &mut kinds {
            k.wipe();
        }
        // A sealed item's buffers are dropped; a file's are kept and overwritten, so those show.
        for k in &kinds {
            match k {
                Kind::File { data, .. } => assert!(data.iter().all(|&x| x == 0)),
                Kind::Sealed { text, file, .. } => assert!(text.is_none() && file.is_none()),
                Kind::Msg { text, .. } => assert!(!text.contains(SECRET) && text.bytes().all(|b| b == 0)),
                _ => {}
            }
        }
    }
}

/// `--host-test` / `--join-test LINK`: the same network path without a window, events on stdout.
fn net_test(mode: Mode) {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let net = net::start(mode, "probe".into(), String::new(), move |e| {
        println!("{}", diagnostic(&e));
        if matches!(e, Ev::Closed) {
            let _ = done_tx.send(());
        }
    });
    let _ = done_rx.recv();
    drop(net);
    net::wipe_all();
}

/// `--drive host RELAY [KEYWORD]` or `--drive join LINK [KEYWORD]`: the network path of the app without a window, for end-to-end tests. Events go
/// to stdout, one per line, fields separated by tabs (texts quoted); commands come from stdin: `send TEXT`, `timed TTL ONCE TEXT` (ONCE is 1 for
/// read-once), `file MIME PATH` and `voice MIME PATH` (the bytes of the file at PATH), `filex` and `voicex TTL ONCE MIME PATH`, `reveal ID`,
/// `admit` (the oldest knock), `remove FINGERPRINT`, `leave`. A message received is printed with its id, ttl and read-once flag; a file with the
/// SHA-256 of its bytes, not the bytes; `revealed` and `expire` name the message by id.
fn drive_test(args: &[String]) {
    use std::io::{BufRead, Write};
    let (what, target, keyword) = (args.first().map(String::as_str), args.get(1).cloned().unwrap_or_default(), args.get(2).cloned().unwrap_or_default());
    let mode = match what {
        Some("host") => Mode::Host { flags: Flags { keyword: !keyword.trim().is_empty(), ..Flags::default() }, relay: Some(target) },
        _ => Mode::Join { link: target },
    };
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let knocks = Arc::new(Mutex::new(std::collections::VecDeque::new()));
    let seen = knocks.clone();
    let say = |l: String| {
        let mut o = std::io::stdout().lock();
        let _ = writeln!(o, "{l}");
        let _ = o.flush();
    };
    let net = net::start(mode, "probe".into(), keyword, move |e| {
        say(match e {
            Ev::Status(m) => format!("status\t{m:?}"),
            Ev::Ready { invite, .. } => format!("ready\t{}", invite.unwrap_or_default()),
            Ev::Members { list, emoji, code, me } => format!("members\t{}\t{emoji}\t{code}\t{me}", list.len() + 1),
            Ev::Proto(Event::Msg { fp, text, .. }) => format!("msg\t{fp}\t{text:?}"),
            Ev::Proto(Event::Join { fp, .. }) => format!("join\t{fp}"),
            Ev::Proto(Event::Leave { fp, .. }) => format!("leave\t{fp}"),
            Ev::Proto(Event::FileStart { fp, name, size, .. }) => format!("filestart\t{fp}\t{name:?}\t{size}"),
            Ev::Proto(Event::File { fp, name, mime, data, .. }) => format!("file\t{fp}\t{name:?}\t{mime}\t{}\t{}", erwinsbox_proto::v5::hex(&erwinsbox_proto::v5::sha256(&data)), data.len()),
            Ev::Item(id, Event::Msg { fp, text, ttl, once, .. }) => format!("msg\t{fp}\t{text:?}\t{id}\t{ttl}\t{once}"),
            Ev::Item(id, Event::File { fp, name, mime, data, ttl, once, .. }) => {
                format!("file\t{fp}\t{name:?}\t{mime}\t{}\t{}\t{id}\t{ttl}\t{once}", erwinsbox_proto::v5::hex(&erwinsbox_proto::v5::sha256(&data)), data.len())
            }
            Ev::Revealed(id, Event::Msg { text, .. }) => format!("revealed\t{id}\t{text:?}"),
            Ev::Revealed(id, Event::File { data, .. }) => format!("revealed\t{id}\t{}", erwinsbox_proto::v5::hex(&erwinsbox_proto::v5::sha256(&data))),
            Ev::Expire(id) => format!("expire\t{id}"),
            Ev::Item(..) | Ev::Revealed(..) => "proto".into(),
            Ev::Proto(_) => "proto".into(),
            Ev::Knock { id, fp } => {
                seen.lock().expect("knocks").push_back(id);
                format!("knock\t{fp}")
            }
            Ev::Admitted => "admitted".into(),
            Ev::Lost { fp, .. } => format!("lost\t{fp}"),
            Ev::Ended(r) => format!("ended\t{r}"),
            Ev::Diag(w, d) => format!("diag\t{w}\t{}", d.map_or("-".into(), |d| d.to_string())),
            Ev::Trace(t) => format!("trace\t{t}"),
            Ev::Failed(m) => format!("failed\t{m:?}"),
            Ev::Closed => {
                let _ = done_tx.send(());
                "closed".into()
            }
        });
    });
    let (line_tx, line_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in std::io::stdin().lock().lines() {
            if line_tx.send(l.unwrap_or_default()).is_err() {
                return;
            }
        }
    });
    loop {
        if done_rx.try_recv().is_ok() {
            break;
        }
        match line_rx.recv_timeout(Duration::from_millis(100)) {
            Ok(l) if l.starts_with("send ") => {
                net.send(Cmd::Send { text: l[5..].to_string(), ttl: 0, once: false });
            }
            Ok(l) if l.starts_with("timed ") => {
                let mut parts = l.splitn(4, ' ').skip(1);
                let (ttl, once) = (parts.next().and_then(|t| t.parse().ok()).unwrap_or(0), parts.next() == Some("1"));
                net.send(Cmd::Send { text: parts.next().unwrap_or("").to_string(), ttl, once });
            }
            Ok(l) if l.starts_with("reveal ") => {
                net.send(Cmd::Reveal { id: l[7..].to_string() });
            }
            Ok(l) if ["file ", "voice ", "filex ", "voicex "].iter().any(|p| l.starts_with(p)) => {
                let voice = l.starts_with("voice");
                let mut parts = l.split(' ').skip(1);
                let (ttl, once) = if l.split(' ').next().is_some_and(|w| w.ends_with('x')) { (parts.next().and_then(|t| t.parse().ok()).unwrap_or(0), parts.next() == Some("1")) } else { (0, false) };
                let mime = parts.next().unwrap_or("").to_string();
                let path = parts.collect::<Vec<_>>().join(" ");
                match std::fs::read(&path) {
                    Ok(data) => {
                        let name = Path::new(&path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        net.send(Cmd::SendFile { name, mime, data, ttl, once, voice });
                    }
                    Err(e) => say(format!("status\t{:?}", format!("{path}: {e}"))),
                }
            }
            Ok(l) if l == "admit" => {
                if let Some(id) = knocks.lock().expect("knocks").pop_front() {
                    net.send(Cmd::Admit { id });
                }
            }
            Ok(l) if l.starts_with("remove ") => {
                net.send(Cmd::Remove { fp: l[7..].to_string() });
            }
            Ok(l) if l == "leave" => {
                net.send(Cmd::Leave);
            }
            Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => {
                net.send(Cmd::Leave);
                let _ = done_rx.recv();
                break;
            }
        }
    }
    drop(net);
    net::wipe_all();
}

fn main() {
    net::wipe_all(); // Tor state a killed earlier run could not delete
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--host-test") {
        return net_test(Mode::Host { flags: Flags::default(), relay: None });
    }
    if let Some(i) = args.iter().position(|a| a == "--drive") {
        return drive_test(&args[i + 1..]);
    }
    if let Some(i) = args.iter().position(|a| a == "--join-test") {
        return net_test(Mode::Join { link: args.get(i + 1).cloned().unwrap_or_default() });
    }
    rune::run(AppSpec::<App> {
        min_size: Some((760.0, 520.0)),
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        scenes: &[("chat", scene_chat), ("connecting", |s| {
            s.screen = Screen::Connecting;
            s.status = "Announcing the address on the Tor network (about a minute)…".into();
        })],
        ..AppSpec::new("Erwin's Box", (980.0, 680.0), init, view)
    });
    net::wipe_all(); // onion keys gone: the address is dead for good
}
