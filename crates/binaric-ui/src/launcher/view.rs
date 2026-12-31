//! The permission sheet: its state, what a click or key does to it, and its frames. No window
//! and no process here, so tests can drive all of it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use binaric::bui::{Cmd, FONT_BOLD, FONT_MONO, FONT_SANS};

use super::grants::{self, Choices, Net};
use super::inspect::{clean, Kind, Preflight, Root, Signer};
use super::terminal;
use crate::app::EXIT_CHORDS;
use crate::render::Renderer;

const BG: u32 = 0x141c_30ff;
const BAR: u32 = 0x1b26_40ff;
const CARD: u32 = 0x2233_55ff;
const LINE: u32 = 0x3a4c_74ff;
const TEXT: u32 = 0xffff_ffff;
const MUTED: u32 = 0xa9b7_d3ff;
const ACCENT: u32 = 0xf5b8_3dff;
const DARK: u32 = 0x141c_30ff;
const BAD: u32 = 0xff7b_7bff;
const GOOD: u32 = 0x62d6_93ff;

const PAD: i32 = 24;
const HEADER_H: i32 = 64;
const FOOTER_H: i32 = 64;
const BUTTON_H: i32 = 34;
/// Longest typed text.
const MAX_FIELD: usize = 1024;
/// Cells listed on the contents page.
const MAX_CELLS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Net,
    Folder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Toggle {
    Dns,
    Sched,
    Mono,
    Clipboard,
    Trust,
    Fullscreen,
    Remember,
    /// "I have read the warnings."
    Acknowledge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Select(usize),
    Page(Page),
    Net(Net),
    Toggle(Toggle),
    Edit(Field),
    Browse,
    BrowseTo(PathBuf),
    BrowsePick,
    Run,
    Copy,
    Terminal,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// No bundle: how to open one, or why this one could not be.
    Empty,
    /// The bundle's roots.
    Roots,
    /// One root: what it asks for.
    Root,
    /// Every cell in the bundle.
    Contents,
    /// Choosing the folder to share.
    Browse,
}

/// What the window has to do after an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    None,
    /// Start this program with these arguments and hide the sheet.
    Run(Vec<OsString>),
    Copy(String),
    Terminal,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

impl Rect {
    fn contains(&self, (x, y): (i32, i32)) -> bool {
        x >= self.x && x < self.x + self.w && y >= self.y && y < self.y + self.h
    }

    fn within(&self, top: i32, bottom: i32) -> Option<Rect> {
        let y = self.y.max(top);
        let h = (self.y + self.h).min(bottom) - y;
        (h > 0).then_some(Rect { y, h, ..*self })
    }
}

/// The folder being looked at and the folders in it.
#[derive(Debug, Default)]
struct Browser {
    at: PathBuf,
    folders: Vec<PathBuf>,
    error: Option<String>,
}

impl Browser {
    fn open(at: PathBuf) -> Browser {
        let mut folders = Vec::new();
        let error = match std::fs::read_dir(&at) {
            Ok(entries) => {
                folders.extend(
                    entries
                        .filter_map(Result::ok)
                        .map(|e| e.path())
                        .filter(|p| p.is_dir())
                        .filter(|p| !name_of(p).starts_with('.')),
                );
                folders.sort_by_key(|p| name_of(p).to_lowercase());
                None
            }
            Err(e) => Some(e.to_string()),
        };
        Browser { at, folders, error }
    }
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

pub struct Sheet {
    pre: Option<Preflight>,
    page: Page,
    root: usize,
    choices: Choices,
    remember: bool,
    acknowledged: bool,
    /// The choices were remembered from an earlier run.
    recalled: bool,
    /// Where choices are remembered; `None` if there is nowhere.
    saved: Option<PathBuf>,
    /// A failure or confirmation, shown until the next action, and whether it is a failure.
    message: Option<(String, bool)>,
    field: Option<Field>,
    browser: Browser,
    scroll: i32,
    scroll_max: i32,
    /// What can be clicked in the last frame, in order; also the Tab order.
    hits: Vec<(Rect, Action)>,
    focus: Option<Action>,
    hover: (i32, i32),
    can_open_terminal: bool,
}

impl Sheet {
    /// `loaded` is the bundle, why it could not be opened, or `None` without one.
    pub fn new(loaded: Option<Result<Preflight, String>>, saved: Option<PathBuf>) -> Sheet {
        let mut sheet = Sheet {
            pre: None,
            page: Page::Empty,
            root: 0,
            choices: Choices::default(),
            remember: false,
            acknowledged: false,
            recalled: false,
            saved,
            message: None,
            field: None,
            browser: Browser::default(),
            scroll: 0,
            scroll_max: 0,
            hits: Vec::new(),
            focus: None,
            hover: (-1, -1),
            can_open_terminal: terminal::available(),
        };
        match loaded {
            Some(Ok(pre)) => sheet.show(pre),
            Some(Err(e)) => sheet.message = Some((e, true)),
            None => {}
        }
        sheet
    }

    /// Opens on the root to run if there is one obvious choice: the only root, or the only one
    /// with a window.
    fn show(&mut self, pre: Preflight) {
        let mut windows = (0..pre.roots.len()).filter(|i| pre.roots[*i].kind == Kind::Gui);
        let only = match (pre.roots.len(), windows.next(), windows.next()) {
            (1, ..) => Some(0),
            (_, Some(i), None) => Some(i),
            _ => None,
        };
        self.pre = Some(pre);
        self.go(Page::Roots);
        if let Some(i) = only {
            self.select(i);
        }
    }

    fn select(&mut self, i: usize) {
        let Some(root) = self.pre.as_ref().and_then(|p| p.roots.get(i)) else {
            return;
        };
        let recalled = self.saved.as_ref().and_then(|dir| grants::load(dir, root));
        self.recalled = recalled.is_some();
        self.remember = self.recalled;
        self.choices = recalled.unwrap_or_default();
        self.acknowledged = false;
        self.root = i;
        self.go(Page::Root);
    }

    fn go(&mut self, page: Page) {
        self.page = page;
        self.scroll = 0;
        self.field = None;
        self.focus = None;
        self.message = None;
    }

    pub fn page(&self) -> Page {
        self.page
    }

    pub fn choices(&self) -> &Choices {
        &self.choices
    }

    pub fn preflight(&self) -> Option<&Preflight> {
        self.pre.as_ref()
    }

    pub fn root(&self) -> Option<&Root> {
        self.pre.as_ref()?.roots.get(self.root)
    }

    pub fn title(&self) -> String {
        match &self.pre {
            Some(p) => format!("{} - Binaric Launcher", clean(&name_of(&p.path), 80)),
            None => "Binaric Launcher".to_string(),
        }
    }

    /// Shows why something went wrong, or a confirmation.
    pub fn say(&mut self, text: impl Into<String>, failure: bool) {
        self.message = Some((text.into(), failure));
        self.scroll = 0;
    }

    fn blocking_notice(&self) -> bool {
        let Some((pre, root)) = self.pre.as_ref().zip(self.root()) else {
            return false;
        };
        pre.notices.iter().any(|n| n.blocking && concerns(n, root))
    }

    fn warnings_read(&self) -> bool {
        self.acknowledged || !self.blocking_notice()
    }

    /// Why the app cannot run now; `None` when it can.
    pub fn held_back(&self) -> Option<String> {
        let Some((pre, root)) = self.pre.as_ref().zip(self.root()) else {
            return Some("No app is open.".to_string());
        };
        if let Signer::Invalid(_) = pre.signer {
            return Some("Blocked: the signature is invalid.".to_string());
        }
        if root.kind != Kind::Gui {
            return Some("This is not a window app.".to_string());
        }
        if root.refusal.is_some() {
            return Some("binaric-ui cannot run this app.".to_string());
        }
        let missing = self.choices.missing(root);
        if !missing.is_empty() {
            return Some(format!("Still needed: {}.", missing.join(", ")));
        }
        if !self.warnings_read() {
            return Some("Read the warnings first.".to_string());
        }
        None
    }

    pub fn act(&mut self, action: Action) -> Effect {
        self.message = None;
        if action != Action::Edit(Field::Net) && action != Action::Edit(Field::Folder) {
            self.field = None;
        }
        match action {
            Action::Select(i) => self.select(i),
            Action::Page(page) => self.go(page),
            Action::Net(net) => {
                self.choices.net = net;
                if net == Net::Custom {
                    self.field = Some(Field::Net);
                }
            }
            Action::Toggle(t) => {
                let on = self.toggle_mut(t);
                *on = !*on;
            }
            Action::Edit(field) => self.field = Some(field),
            Action::Browse => {
                let start = Path::new(&self.choices.folder);
                let start = if start.is_dir() {
                    start.to_path_buf()
                } else {
                    home().unwrap_or_else(|| PathBuf::from(std::path::MAIN_SEPARATOR_STR))
                };
                self.go(Page::Browse);
                self.browser = Browser::open(start);
            }
            Action::BrowseTo(path) => {
                self.go(Page::Browse);
                self.browser = Browser::open(path);
            }
            Action::BrowsePick => {
                let at = self.browser.at.clone();
                self.go(Page::Root);
                self.set_folder(&at);
            }
            Action::Run => return self.run(),
            Action::Copy => {
                let (Some(pre), Some(root)) = (&self.pre, self.root()) else {
                    return Effect::None;
                };
                match terminal::command_line(pre, root) {
                    Ok(text) => return Effect::Copy(text),
                    Err(e) => self.say(e, true),
                }
            }
            Action::Terminal => {
                let valid = |p: &Preflight| !matches!(p.signer, Signer::Invalid(_));
                if self.pre.as_ref().is_some_and(valid) && self.warnings_read() {
                    return Effect::Terminal;
                }
            }
            Action::Close => return Effect::Close,
        }
        Effect::None
    }

    fn run(&mut self) -> Effect {
        // Checked again here, whatever the button looked like.
        if let Some(why) = self.held_back() {
            self.say(why, true);
            return Effect::None;
        }
        let (Some(pre), Some(root)) = (&self.pre, self.root()) else {
            return Effect::None;
        };
        let args = match self.choices.run_args(pre, root) {
            Ok(args) => args,
            Err(e) => {
                self.say(e, true);
                return Effect::None;
            }
        };
        if let Some(dir) = &self.saved {
            let kept = if self.remember {
                grants::save(dir, root, &self.choices)
            } else {
                grants::forget(dir, root)
            };
            if let Err(e) = kept {
                eprintln!("[binaric-launcher] cannot remember the choices: {e}");
            }
        }
        Effect::Run(args)
    }

    fn toggle_mut(&mut self, t: Toggle) -> &mut bool {
        match t {
            Toggle::Dns => &mut self.choices.dns,
            Toggle::Sched => &mut self.choices.sched,
            Toggle::Mono => &mut self.choices.mono,
            Toggle::Clipboard => &mut self.choices.clipboard,
            Toggle::Trust => &mut self.choices.trust,
            Toggle::Fullscreen => &mut self.choices.fullscreen,
            Toggle::Remember => &mut self.remember,
            Toggle::Acknowledge => &mut self.acknowledged,
        }
    }

    /// A folder dropped on the window or picked in the browser.
    pub fn set_folder(&mut self, path: &Path) {
        match path.to_str() {
            Some(text) => self.choices.folder = text.to_string(),
            None => self.say("That folder's name is not text.", true),
        }
    }

    /// Whether the page being shown has a use for a dropped folder.
    pub fn wants_folder(&self) -> bool {
        matches!(self.page, Page::Root | Page::Browse)
            && self
                .root()
                .is_some_and(|r| r.kind == Kind::Gui && r.caps.iter().any(|c| c == "fs_root"))
    }

    // Input.

    pub fn hover(&mut self, at: (i32, i32)) {
        self.hover = at;
    }

    pub fn hit(&self, at: (i32, i32)) -> Option<Action> {
        self.hits
            .iter()
            .find(|(r, _)| r.contains(at))
            .map(|(_, a)| a.clone())
    }

    /// Everything that can be clicked in the last frame.
    pub fn actions(&self) -> Vec<Action> {
        self.hits.iter().map(|(_, a)| a.clone()).collect()
    }

    pub fn scroll_by(&mut self, dy: i32) {
        self.scroll = self.scroll.saturating_add(dy).clamp(0, self.scroll_max);
    }

    pub fn editing(&self) -> bool {
        self.field.is_some()
    }

    fn field_mut(&mut self) -> Option<&mut String> {
        Some(match self.field? {
            Field::Net => &mut self.choices.net_text,
            Field::Folder => &mut self.choices.folder,
        })
    }

    pub fn type_text(&mut self, text: &str) {
        if let Some(field) = self.field_mut() {
            let room = MAX_FIELD.saturating_sub(field.chars().count());
            field.extend(text.chars().filter(|c| !c.is_control()).take(room));
        }
    }

    /// Backspace, or everything with `all`.
    pub fn erase(&mut self, all: bool) {
        if let Some(field) = self.field_mut() {
            if all {
                field.clear();
            } else {
                field.pop();
            }
        }
    }

    pub fn stop_editing(&mut self) {
        self.field = None;
    }

    /// Tab, or Shift+Tab with `back`.
    pub fn move_focus(&mut self, back: bool) {
        self.field = None;
        let n = self.hits.len();
        if n == 0 {
            return;
        }
        let at = self
            .focus
            .as_ref()
            .and_then(|f| self.hits.iter().position(|(_, a)| a == f));
        let next = match (at, back) {
            (None, false) => 0,
            (None, true) => n - 1,
            (Some(i), false) => (i + 1) % n,
            (Some(i), true) => (i + n - 1) % n,
        };
        self.focus = Some(self.hits[next].1.clone());
    }

    /// Enter or Space: the action chosen with Tab.
    pub fn focused(&self) -> Option<Action> {
        self.focus.clone()
    }

    // Drawing.

    /// The frame for a window of `size` logical pixels. It also decides what clicks hit.
    pub fn frame(&mut self, renderer: &mut Renderer, size: (i64, i64)) -> Vec<Cmd> {
        let w = size.0.clamp(320, 16_384) as i32;
        let h = size.1.clamp(200, 16_384) as i32;
        // A second pass if the content turned out shorter than the scroll position.
        let mut pen = self.draw(renderer, w, h);
        if self.scroll > pen.scroll_max {
            self.scroll = pen.scroll_max;
            pen = self.draw(renderer, w, h);
        }
        let Pen {
            cmds,
            hits,
            scroll_max,
            ..
        } = pen;
        self.hits = hits;
        self.scroll_max = scroll_max;
        cmds
    }

    fn draw<'r>(&self, renderer: &'r mut Renderer, w: i32, h: i32) -> Pen<'r> {
        let mut p = Pen {
            renderer,
            cmds: vec![Cmd::Clear { rgba: BG }],
            hits: Vec::new(),
            x: PAD,
            w: w - 2 * PAD,
            y: HEADER_H + 18 - self.scroll,
            top: HEADER_H,
            bottom: h - FOOTER_H,
            hover: self.hover,
            focus: self.focus.clone(),
            scroll_max: 0,
        };
        p.cmds.push(Cmd::ClipPush {
            x: 0,
            y: HEADER_H,
            w,
            h: (h - FOOTER_H - HEADER_H).max(0),
        });
        if let Some((text, failure)) = &self.message {
            let (kind, color) = if *failure {
                ("COULD NOT DO THAT", BAD)
            } else {
                ("DONE", GOOD)
            };
            p.banner(kind, color, &clean(text, 1000));
        }
        match self.page {
            Page::Empty => self.draw_empty(&mut p),
            Page::Roots => self.draw_roots(&mut p),
            Page::Root => self.draw_root(&mut p),
            Page::Contents => self.draw_contents(&mut p),
            Page::Browse => self.draw_browse(&mut p),
        }
        p.scroll_max = (p.y + self.scroll + 12 - p.bottom).max(0);
        p.cmds.push(Cmd::ClipPop);

        // Bars last: nothing in the page can cover them, and their hits are not clipped by it.
        p.fill(0, 0, w, HEADER_H, 0, BAR);
        p.fill(0, h - FOOTER_H, w, FOOTER_H, 0, BAR);
        (p.top, p.bottom) = (0, h);
        self.draw_header(&mut p, w);
        self.draw_footer(&mut p, w, h);
        p
    }

    fn draw_header(&self, p: &mut Pen<'_>, w: i32) {
        let (title, sub) = match (&self.pre, self.page, self.root()) {
            (Some(pre), Page::Root, Some(root)) => (
                clean(&root.name, 100),
                format!(
                    "{} in {}",
                    match root.kind {
                        Kind::Gui => "Window app",
                        Kind::Cli => "Command-line app",
                        Kind::Library => "Library function",
                    },
                    clean(&name_of(&pre.path), 100)
                ),
            ),
            (Some(_), Page::Browse, _) => (
                "Choose a folder".to_string(),
                "The app can read and change everything in it, and nothing outside it.".to_string(),
            ),
            (Some(pre), page, _) => (
                clean(&name_of(&pre.path), 100),
                if page == Page::Contents {
                    format!("{} programs inside", pre.cells.len())
                } else {
                    format!("{} entry points", pre.roots.len())
                },
            ),
            (None, ..) => (
                "Binaric Launcher".to_string(),
                "See what an app wants before it runs.".to_string(),
            ),
        };
        p.line_at(PAD, 11, w - 2 * PAD, FONT_BOLD, 18, TEXT, &title);
        p.line_at(PAD, 37, w - 2 * PAD, FONT_SANS, 13, MUTED, &sub);
    }

    fn draw_footer(&self, p: &mut Pen<'_>, w: i32, h: i32) {
        let y = h - FOOTER_H + (FOOTER_H - BUTTON_H) / 2;
        let mut right = w - PAD;
        let mut place = |p: &mut Pen<'_>, label: &str, action: Action, style: Style| {
            let bw = p.button_width(label);
            right -= bw;
            p.button(right, y, bw, label, action, style);
            right -= 10;
        };
        let mut status = None;
        match (self.page, self.root()) {
            (Page::Root, Some(root)) if root.kind == Kind::Gui => {
                status = self.held_back();
                let style = if status.is_none() {
                    Style::Primary
                } else {
                    Style::Off
                };
                place(p, "Run", Action::Run, style);
                place(p, "Close", Action::Close, Style::Plain);
            }
            (Page::Browse, _) => {
                place(p, "Share this folder", Action::BrowsePick, Style::Primary);
                place(p, "Cancel", Action::Page(Page::Root), Style::Plain);
            }
            _ => place(p, "Close", Action::Close, Style::Primary),
        }
        let many = self.pre.as_ref().is_some_and(|p| p.roots.len() > 1);
        let mut left = PAD;
        let back = match self.page {
            Page::Root if many => Some(("All entry points", Page::Roots)),
            Page::Contents if many => Some(("Back", Page::Roots)),
            Page::Contents => Some(("Back", Page::Root)),
            _ => None,
        };
        if let Some((label, page)) = back {
            let bw = p.button_width(label);
            p.button(left, y, bw, label, Action::Page(page), Style::Plain);
            left += bw + 14;
        }
        if let Some(status) = status {
            p.line_at(left, y + 8, right - left, FONT_SANS, 13, ACCENT, &status);
        }
    }

    fn draw_empty(&self, p: &mut Pen<'_>) {
        p.text(
            FONT_SANS,
            15,
            TEXT,
            "Double-click a .bnr file, or drop one here.",
        );
        p.gap(8);
        p.text(
            FONT_SANS,
            13,
            MUTED,
            "You will see who signed it and what it wants to use. Nothing runs until you press Run.",
        );
    }

    fn draw_trust(&self, p: &mut Pen<'_>, pre: &Preflight, root: Option<&Root>) {
        match &pre.signer {
            Signer::Invalid(why) => p.banner(
                "INVALID SIGNATURE",
                BAD,
                &format!("{why} It was damaged or changed after it was signed, and will not run."),
            ),
            Signer::Unsigned => p.banner(
                "UNSIGNED",
                ACCENT,
                "Nobody vouches for this file. It can still use only what you allow.",
            ),
            Signer::Unknown { fingerprint } => p.banner(
                "UNKNOWN SIGNER",
                ACCENT,
                &format!(
                    "The signature is valid, but the key is not one you trust: {}…",
                    &fingerprint[..fingerprint.len().min(16)]
                ),
            ),
            Signer::Trusted { label, fingerprint } => p.banner(
                "TRUSTED SIGNER",
                GOOD,
                &format!(
                    "{} ({}…)",
                    clean(label, 100),
                    &fingerprint[..fingerprint.len().min(16)]
                ),
            ),
        }
        for n in &pre.notices {
            if root.is_none_or(|r| concerns(n, r)) {
                let color = if n.blocking { BAD } else { ACCENT };
                p.banner(n.kind, color, &clean(&n.text, 1000));
            }
        }
    }

    fn draw_roots(&self, p: &mut Pen<'_>) {
        let Some(pre) = &self.pre else { return };
        self.draw_trust(p, pre, None);
        p.heading("Entry points");
        for (i, root) in pre.roots.iter().enumerate() {
            let kind = match root.kind {
                Kind::Gui => "window app",
                Kind::Cli => "command line",
                Kind::Library => "library",
            };
            let caps = root.caps.iter().map(String::as_str);
            let caps: Vec<_> = caps.filter(|c| *c != "window").collect();
            let caps = if caps.is_empty() {
                "asks for nothing".to_string()
            } else {
                format!("asks for {}", caps.join(", "))
            };
            p.row(
                &clean(&root.name, 100),
                &format!("{kind}, {caps}"),
                Action::Select(i),
            );
        }
        p.gap(6);
        p.inline_button("See everything inside", Action::Page(Page::Contents));
    }

    fn draw_root(&self, p: &mut Pen<'_>) {
        let Some((pre, root)) = self.pre.as_ref().zip(self.root()) else {
            return;
        };
        self.draw_trust(p, pre, Some(root));
        match root.kind {
            Kind::Gui => self.draw_gui(p, root),
            Kind::Cli => self.draw_cli(p, pre, root),
            Kind::Library => {
                p.text(
                    FONT_SANS,
                    14,
                    TEXT,
                    "This is a function for other Binaric programs to call. It opens no window and can touch nothing on this computer.",
                );
                p.gap(10);
            }
        }
        p.heading("Details");
        p.pair("Takes and returns", &clean(&root.signature, 2000));
        p.pair("Effects", &or_none(&root.effects.join(", ")));
        p.pair("Program", &format!("#{}", root.hash));
        p.pair(
            "Advisories",
            &match (pre.advisories_checked, pre.advisories_ignored.first()) {
                (false, _) => "not checked: none have been downloaded to this computer".to_string(),
                (true, None) => "checked against the copy on this computer".to_string(),
                (true, Some(why)) => format!(
                    "checked against the copy on this computer, except {} left out: {}",
                    pre.advisories_ignored.len(),
                    clean(why, 300)
                ),
            },
        );
        p.gap(6);
        p.inline_button("See everything inside", Action::Page(Page::Contents));
    }

    fn draw_gui(&self, p: &mut Pen<'_>, root: &Root) {
        if let Some(why) = &root.refusal {
            p.banner("CANNOT RUN HERE", BAD, &clean(why, 1000));
            return;
        }
        let c = &self.choices;
        let has = |cap: &str| root.caps.iter().any(|x| x == cap);
        let asks = [
            "net",
            "dns",
            "fs_root",
            "clipboard",
            "trust",
            "sched",
            "mono",
        ];
        let asks_any = asks.iter().any(|cap| has(cap));
        p.heading("What it asks for");
        if self.recalled && (asks_any || root.fullscreen) {
            p.text(
                FONT_SANS,
                13,
                MUTED,
                "Filled in from the last time you ran exactly this program.",
            );
            p.gap(8);
        }
        if !asks_any {
            p.text(
                FONT_SANS,
                14,
                TEXT,
                "Only its own window. It cannot reach your files, the network, the clipboard or other programs.",
            );
            p.gap(8);
        }
        if has("net") {
            p.item(
                "Network",
                "Connect to other computers. Choose how far it may reach.",
            );
            p.choice(&[
                ("None", c.net == Net::None, Action::Net(Net::None)),
                ("Local network", c.net == Net::Lan, Action::Net(Net::Lan)),
                (
                    "One host or range",
                    c.net == Net::Custom,
                    Action::Net(Net::Custom),
                ),
                ("Anywhere", c.net == Net::Any, Action::Net(Net::Any)),
            ]);
            if c.net == Net::Custom {
                p.field(
                    &c.net_text,
                    "example.com, 10.0.0.0/8 or example.com:443",
                    self.field == Some(Field::Net),
                    Action::Edit(Field::Net),
                );
                match c.policy() {
                    Ok(Some(net)) => p.note(MUTED, &format!("Limit: {}", net.text())),
                    Err(e) if !c.net_text.is_empty() => p.note(ACCENT, &clean(&e, 300)),
                    _ => {}
                }
            }
            if root.listens {
                p.note(
                    ACCENT,
                    "It can also accept incoming connections. The limit does not cover those.",
                );
            }
            p.gap(10);
        }
        if has("fs_root") {
            p.item(
                "A folder",
                "Read and change everything in one folder that you choose.",
            );
            p.field(
                &c.folder,
                "No folder chosen",
                self.field == Some(Field::Folder),
                Action::Edit(Field::Folder),
            );
            p.gap(6);
            p.inline_button("Browse", Action::Browse);
            let path = Path::new(&c.folder);
            if !c.folder.is_empty() && !(path.is_absolute() && path.is_dir()) {
                p.note(ACCENT, "That is not a folder. Enter its full path.");
            } else if !c.folder.is_empty() && is_broad(path) {
                p.note(
                    ACCENT,
                    "This holds everything you own. A folder just for this app is safer.",
                );
            }
            p.gap(10);
        }
        for (cap, on, toggle, name, what) in [
            (
                "dns",
                c.dns,
                Toggle::Dns,
                "Name lookup",
                "Ask the network's DNS server about any name.",
            ),
            (
                "clipboard",
                c.clipboard,
                Toggle::Clipboard,
                "Clipboard",
                "Read and replace what you copy, passwords included.",
            ),
            (
                "trust",
                c.trust,
                Toggle::Trust,
                "Trusted keys",
                "Read the list of public keys you trust.",
            ),
            (
                "sched",
                c.sched,
                Toggle::Sched,
                "Background tasks",
                "Do several things at once while its window is open.",
            ),
            (
                "mono",
                c.mono,
                Toggle::Mono,
                "Timer",
                "Measure elapsed time.",
            ),
        ] {
            if has(cap) {
                p.toggle(name, what, on, Action::Toggle(toggle));
            }
        }
        if has("args") {
            p.note(
                MUTED,
                "It also reads command-line arguments. Started from here, it gets none.",
            );
            p.gap(6);
        }
        if root.fullscreen {
            p.toggle(
                "Fullscreen (optional)",
                &format!(
                    "Cover the whole screen, title bar included. {EXIT_CHORDS} always leaves it."
                ),
                c.fullscreen,
                Action::Toggle(Toggle::Fullscreen),
            );
        }
        if (asks_any || root.fullscreen) && self.saved.is_some() {
            p.toggle(
                "Remember for this program",
                "Only for this exact program: any change to it asks again.",
                self.remember,
                Action::Toggle(Toggle::Remember),
            );
        }
        self.draw_acknowledge(p);
        p.gap(6);
    }

    fn draw_acknowledge(&self, p: &mut Pen<'_>) {
        if self.blocking_notice() {
            p.toggle(
                "I have read the warnings above",
                "Without this, it does not run.",
                self.acknowledged,
                Action::Toggle(Toggle::Acknowledge),
            );
        }
    }

    fn draw_cli(&self, p: &mut Pen<'_>, pre: &Preflight, root: &Root) {
        p.text(
            FONT_SANS,
            14,
            TEXT,
            "This app has no window. It runs in a terminal.",
        );
        p.gap(8);
        p.pair("Asks for", &or_none(&root.caps.join(", ")));
        if matches!(pre.signer, Signer::Invalid(_)) {
            return;
        }
        self.draw_acknowledge(p);
        let can_open = self.can_open_terminal && self.warnings_read();
        match terminal::command_line(pre, root) {
            Ok(command) => {
                p.pair("Command", &command);
                p.gap(6);
                let mut buttons = vec![("Copy command", Action::Copy)];
                if can_open {
                    buttons.push(("Open in Terminal", Action::Terminal));
                }
                p.inline_buttons(&buttons);
                if can_open {
                    p.note(
                        MUTED,
                        "Open in Terminal gives it no permissions. If it needs some, it stops and says which.",
                    );
                }
            }
            Err(e) => p.note(ACCENT, &format!("No command to copy: {e}.")),
        }
        p.gap(10);
    }

    fn draw_contents(&self, p: &mut Pen<'_>) {
        let Some(pre) = &self.pre else { return };
        for cell in pre.cells.iter().take(MAX_CELLS) {
            let name = cell
                .name
                .as_ref()
                .map_or_else(|| "(no name)".to_string(), |n| clean(n, 100));
            let effects = if cell.effects.is_empty() {
                "pure".to_string()
            } else {
                cell.effects.join(", ")
            };
            p.fixed_line(FONT_SANS, 14, TEXT, &format!("{name}   ({effects})"));
            p.fixed_line(FONT_MONO, 11, MUTED, &format!("#{}", cell.hash));
            p.gap(6);
        }
        if pre.cells.len() > MAX_CELLS {
            p.note(MUTED, &format!("and {} more", pre.cells.len() - MAX_CELLS));
        }
    }

    fn draw_browse(&self, p: &mut Pen<'_>) {
        p.pair("Folder", &clean(&self.browser.at.to_string_lossy(), 1000));
        if is_broad(&self.browser.at) {
            p.note(
                ACCENT,
                "This holds everything you own. A folder just for this app is safer.",
            );
        }
        p.gap(6);
        if let Some(up) = self.browser.at.parent() {
            p.row("..", "up one level", Action::BrowseTo(up.to_path_buf()));
        }
        if let Some(e) = &self.browser.error {
            p.note(BAD, &clean(e, 300));
        }
        for folder in self.browser.folders.iter().take(MAX_CELLS) {
            p.row(
                &clean(&name_of(folder), 100),
                "",
                Action::BrowseTo(folder.clone()),
            );
        }
    }
}

fn concerns(n: &super::inspect::Notice, root: &Root) -> bool {
    n.roots.is_empty() || n.roots.contains(&root.name)
}

fn or_none(text: &str) -> String {
    if text.is_empty() {
        "nothing".to_string()
    } else {
        text.to_string()
    }
}

fn home() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// The home folder or anything above it.
fn is_broad(path: &Path) -> bool {
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let path = real(path);
    path.parent().is_none() || home().is_some_and(|h| real(&h).starts_with(&path))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Primary,
    Plain,
    /// Drawn grey and not clickable.
    Off,
}

/// Lays a page out from the top down.
struct Pen<'r> {
    renderer: &'r mut Renderer,
    cmds: Vec<Cmd>,
    hits: Vec<(Rect, Action)>,
    x: i32,
    w: i32,
    y: i32,
    /// The part of the window the page shows through; hits are cut to it.
    top: i32,
    bottom: i32,
    hover: (i32, i32),
    focus: Option<Action>,
    scroll_max: i32,
}

impl Pen<'_> {
    fn gap(&mut self, h: i32) {
        self.y += h;
    }

    fn fill(&mut self, x: i32, y: i32, w: i32, h: i32, radius: u16, rgba: u32) {
        self.cmds.push(Cmd::FillRect {
            x,
            y,
            w: w.max(0),
            h: h.max(0),
            radius,
            rgba,
        });
    }

    fn stroke(&mut self, r: Rect, radius: u16, rgba: u32) {
        self.cmds.push(Cmd::StrokeRect {
            x: r.x,
            y: r.y,
            w: r.w.max(0),
            h: r.h.max(0),
            radius,
            stroke_px: if rgba == LINE { 1 } else { 2 },
            rgba,
        });
    }

    fn hit(&mut self, r: Rect, action: Action) {
        if let Some(r) = r.within(self.top, self.bottom) {
            self.hits.push((r, action));
        }
    }

    fn border(&self, r: Rect, action: &Action) -> u32 {
        if self.focus.as_ref() == Some(action) {
            TEXT
        } else if r.contains(self.hover) {
            MUTED
        } else {
            LINE
        }
    }

    fn width(&mut self, font: u16, size: u16, text: &str) -> i32 {
        self.renderer.measure_text(font, size, None, text).0 as i32
    }

    /// One line, cut to `w` with an ellipsis.
    #[allow(clippy::too_many_arguments)]
    fn line_at(&mut self, x: i32, y: i32, w: i32, font: u16, size: u16, rgba: u32, text: &str) {
        if w <= 0 {
            return;
        }
        let mut shown = text.to_string();
        if self.width(font, size, text) > w {
            let ends: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
            let (mut lo, mut hi) = (0, ends.len());
            while lo < hi {
                let mid = (lo + hi) / 2;
                if self.width(font, size, &format!("{}…", &text[..ends[mid]])) <= w {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            shown = format!("{}…", &text[..ends[lo.saturating_sub(1)]]);
        }
        self.cmds.push(Cmd::DrawText {
            x,
            y,
            max_w: 0,
            font_id: font,
            size_px: size,
            rgba,
            text: shown,
        });
    }

    /// One line at a height that needs no measuring, skipped when out of view: for long lists.
    fn fixed_line(&mut self, font: u16, size: u16, rgba: u32, text: &str) {
        let h = i32::from(size) + 6;
        if self.y + h > self.top && self.y < self.bottom {
            self.line_at(self.x, self.y, self.w, font, size, rgba, text);
        }
        self.y += h;
    }

    /// Wrapped text at `x`, `w` wide; returns its height.
    #[allow(clippy::too_many_arguments)]
    fn wrapped(&mut self, x: i32, w: i32, font: u16, size: u16, rgba: u32, text: &str) -> i32 {
        let w = w.max(40);
        let h = self
            .renderer
            .measure_text(font, size, Some(w as u32), text)
            .1 as i32;
        self.cmds.push(Cmd::DrawText {
            x,
            y: self.y,
            max_w: w,
            font_id: font,
            size_px: size,
            rgba,
            text: text.to_string(),
        });
        self.y += h;
        h
    }

    fn text(&mut self, font: u16, size: u16, rgba: u32, text: &str) {
        self.wrapped(self.x, self.w, font, size, rgba, text);
    }

    fn heading(&mut self, text: &str) {
        self.gap(6);
        self.text(FONT_BOLD, 15, TEXT, text);
        self.gap(8);
    }

    fn note(&mut self, rgba: u32, text: &str) {
        self.gap(6);
        self.text(FONT_SANS, 13, rgba, text);
    }

    fn pair(&mut self, name: &str, value: &str) {
        self.text(FONT_SANS, 12, MUTED, name);
        self.gap(1);
        self.text(FONT_MONO, 12, TEXT, value);
        self.gap(8);
    }

    fn item(&mut self, name: &str, what: &str) {
        self.text(FONT_BOLD, 14, TEXT, name);
        self.gap(1);
        self.text(FONT_SANS, 13, MUTED, what);
        self.gap(8);
    }

    /// A card with a colored edge.
    fn banner(&mut self, kind: &str, color: u32, text: &str) {
        let at = self.cmds.len();
        let y = self.y;
        self.gap(10);
        self.wrapped(self.x + 16, self.w - 32, FONT_BOLD, 13, color, kind);
        self.gap(2);
        self.wrapped(self.x + 16, self.w - 32, FONT_SANS, 13, TEXT, text);
        self.gap(10);
        let card = |x, w, rgba| Cmd::FillRect {
            x,
            y,
            w,
            h: self.y - y,
            radius: 0,
            rgba,
        };
        let cards = [card(self.x, self.w, CARD), card(self.x, 4, color)];
        self.cmds.splice(at..at, cards);
        self.gap(10);
    }

    /// A clickable line with a muted remark.
    fn row(&mut self, name: &str, remark: &str, action: Action) {
        let r = Rect {
            x: self.x,
            y: self.y,
            w: self.w,
            h: 36,
        };
        if r.within(self.top, self.bottom).is_some() {
            self.fill(r.x, r.y, r.w, r.h, 6, CARD);
            let border = self.border(r, &action);
            self.stroke(r, 6, border);
            let name_w = self.width(FONT_SANS, 14, name).min(r.w / 2);
            self.line_at(r.x + 12, r.y + 9, name_w + 1, FONT_SANS, 14, TEXT, name);
            self.line_at(
                r.x + 24 + name_w,
                r.y + 10,
                r.w - name_w - 36,
                FONT_SANS,
                13,
                MUTED,
                remark,
            );
            self.hit(r, action);
        }
        self.gap(42);
    }

    fn button_width(&mut self, label: &str) -> i32 {
        self.width(FONT_BOLD, 14, label) + 32
    }

    fn button(&mut self, x: i32, y: i32, w: i32, label: &str, action: Action, style: Style) {
        let r = Rect {
            x,
            y,
            w,
            h: BUTTON_H,
        };
        let (back, ink) = match style {
            Style::Primary => (ACCENT, DARK),
            Style::Plain => (CARD, TEXT),
            Style::Off => (CARD, LINE),
        };
        self.fill(x, y, w, BUTTON_H, 6, back);
        if style != Style::Off {
            let border = self.border(r, &action);
            if style == Style::Plain || border != LINE {
                self.stroke(r, 6, border);
            }
            self.hit(r, action);
        }
        self.line_at(x + 16, y + 8, w - 16, FONT_BOLD, 14, ink, label);
    }

    fn inline_button(&mut self, label: &str, action: Action) {
        self.inline_buttons(&[(label, action)]);
    }

    /// Buttons side by side, on more lines if they do not fit.
    fn inline_buttons(&mut self, buttons: &[(&str, Action)]) {
        let styled: Vec<_> = buttons
            .iter()
            .map(|(label, action)| (*label, Style::Plain, action.clone()))
            .collect();
        self.flow(&styled);
    }

    /// Like `inline_buttons`, with the chosen ones filled.
    fn choice(&mut self, options: &[(&str, bool, Action)]) {
        let styled: Vec<_> = options
            .iter()
            .map(|(label, on, action)| {
                let style = if *on { Style::Primary } else { Style::Plain };
                (*label, style, action.clone())
            })
            .collect();
        self.flow(&styled);
    }

    fn flow(&mut self, buttons: &[(&str, Style, Action)]) {
        let mut x = self.x;
        for (label, style, action) in buttons {
            let w = self.button_width(label);
            if x > self.x && x + w > self.x + self.w {
                x = self.x;
                self.gap(BUTTON_H + 8);
            }
            self.button(x, self.y, w, label, action.clone(), *style);
            x += w + 8;
        }
        self.gap(BUTTON_H);
    }

    fn field(&mut self, text: &str, hint: &str, editing: bool, action: Action) {
        self.gap(8);
        let r = Rect {
            x: self.x,
            y: self.y,
            w: self.w,
            h: BUTTON_H,
        };
        self.fill(r.x, r.y, r.w, r.h, 4, BG);
        let border = if editing {
            ACCENT
        } else {
            self.border(r, &action)
        };
        self.stroke(r, 4, border);
        self.hit(r, action);
        let inner = r.w - 24;
        if text.is_empty() && !editing {
            self.line_at(r.x + 12, r.y + 9, inner, FONT_SANS, 13, MUTED, hint);
        } else {
            // The end is what is being typed: drop characters from the front until it fits.
            let mut shown = clean(text, MAX_FIELD);
            if editing {
                shown.push('|');
            }
            while self.width(FONT_MONO, 13, &shown) > inner {
                let over = (self.width(FONT_MONO, 13, &shown) - inner) / 8 + 1;
                shown = shown.chars().skip(over as usize).collect();
            }
            self.line_at(r.x + 12, r.y + 9, inner, FONT_MONO, 13, TEXT, &shown);
        }
        self.gap(BUTTON_H);
    }

    /// A check box with a name and an explanation; all of it is clickable.
    fn toggle(&mut self, name: &str, what: &str, on: bool, action: Action) {
        let y = self.y;
        self.wrapped(self.x + 34, self.w - 34, FONT_BOLD, 14, TEXT, name);
        self.gap(1);
        self.wrapped(self.x + 34, self.w - 34, FONT_SANS, 13, MUTED, what);
        let area = Rect {
            x: self.x,
            y,
            w: self.w,
            h: self.y - y,
        };
        let mark = Rect {
            x: self.x,
            y: y + 1,
            w: 20,
            h: 20,
        };
        self.fill(mark.x, mark.y, 20, 20, 4, if on { ACCENT } else { BG });
        let border = match self.border(area, &action) {
            LINE => MUTED,
            other => other,
        };
        self.stroke(mark, 4, border);
        if on {
            for (x0, y0, x1, y1) in [(5, 10, 9, 14), (9, 14, 16, 6)] {
                self.cmds.push(Cmd::Line {
                    x0: mark.x + x0,
                    y0: mark.y + y0,
                    x1: mark.x + x1,
                    y1: mark.y + y1,
                    stroke_px: 2,
                    rgba: DARK,
                });
            }
        }
        self.hit(area, action);
        self.gap(14);
    }
}
