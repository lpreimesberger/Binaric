//! The launcher a double-clicked `.bnr` opens: who signed it, what is known against it and what
//! it wants, before any of it runs. The user allows what they like, and Run starts
//! `binaric-ui run` with exactly those flags in a process of its own.
//!
//! The launcher itself runs nothing from the bundle and never uses the network. [`inspect`]
//! reads the file, [`grants`] turns choices into flags, [`view`] is the sheet, [`terminal`]
//! handles command-line apps, and this module is the window around them.

pub mod grants;
pub mod inspect;
pub mod terminal;
pub mod view;

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use binaric::ui::ClipboardHost;
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{ElementState, Ime, MouseButton, WindowEvent};
use winit::event_loop::{ActiveEventLoop, EventLoop, EventLoopProxy};
use winit::keyboard::{Key, ModifiersState, NamedKey};
use winit::window::WindowId;

use crate::app::parse_side;
use crate::clipboard::DesktopClipboard;
use crate::images::ImageStore;
use crate::live::{scroll_delta, Surface};
use crate::render::{font_database, to_png, FontMode, Renderer};
use inspect::Places;
use view::{Action, Effect, Sheet};

const USAGE: &str =
    "usage: binaric-ui open [app.bnr] [--screenshot <out.png>] [--width <px>] [--height <px>]

Shows who signed the bundle and what it asks for, and runs it with what you allow. Nothing
runs before that. --screenshot writes the sheet as a PNG instead of opening a window.";

const SIZE: (u32, u32) = (680, 640);
/// A click this soon after the sheet appears was meant for what was there before, such as the
/// rest of a double-click.
const SETTLE: Duration = Duration::from_millis(600);
/// How much of a failed app's stderr is kept.
const MAX_STDERR: usize = 64 << 10;

/// `binaric-ui open ...` and `binaric-launcher ...`.
pub fn cmd_open(args: &[OsString]) -> Result<u8, String> {
    let mut file = None;
    let mut screenshot = None;
    let mut size = SIZE;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("missing value\n\n{USAGE}"));
        match arg.to_str() {
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return Ok(0);
            }
            Some("--screenshot") => screenshot = Some(PathBuf::from(value()?)),
            Some(flag @ ("--width" | "--height")) => {
                let side = parse_side(flag, value()?.to_str().unwrap_or_default())?;
                if flag == "--width" {
                    size.0 = side;
                } else {
                    size.1 = side;
                }
            }
            Some(flag) if flag.starts_with("--") => {
                return Err(format!("unknown option '{flag}'\n\n{USAGE}"));
            }
            _ if file.is_none() => file = Some(PathBuf::from(arg)),
            _ => return Err(format!("one file at a time\n\n{USAGE}")),
        }
    }
    let loaded = file.map(|f| inspect::preflight(&f, &Places::user()));
    let sheet = Sheet::new(loaded, grants::default_dir());
    match screenshot {
        Some(out) => write_screenshot(sheet, size, &out).map(|()| 0),
        None => open_window(sheet, size),
    }
}

fn write_screenshot(mut sheet: Sheet, (w, h): (u32, u32), out: &Path) -> Result<(), String> {
    let mut renderer = Renderer::new(FontMode::System);
    let frame = sheet.frame(&mut renderer, (w.into(), h.into()));
    let pixmap = renderer
        .render(&frame, w, h, 1.0)
        .ok_or_else(|| format!("cannot render a {w}x{h} frame"))?;
    std::fs::write(out, to_png(&pixmap)?)
        .map_err(|e| format!("failed to write '{}': {e}", out.display()))
}

/// How the app's process ended.
enum Ended {
    /// It ran and returned, with this status.
    Returned(u8),
    /// It could not start, was stopped or crashed.
    Failed(String),
}

/// Starts this program again as `run ...` and reports when it ends.
fn start(args: &[OsString], proxy: EventLoopProxy<Ended>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find binaric-ui: {e}"))?;
    let mut child = Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start the app: {e}"))?;
    std::thread::spawn(move || {
        // Read to the end, so that the app never waits for us, but keep only the tail.
        let mut tail = Vec::new();
        if let Some(mut err) = child.stderr.take() {
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = err.read(&mut buf) {
                tail.extend_from_slice(&buf[..n]);
                if tail.len() > 2 * MAX_STDERR {
                    tail.drain(..tail.len() - MAX_STDERR);
                }
            }
        }
        let ended = match child.wait() {
            Ok(status) => ended(status.code(), &String::from_utf8_lossy(&tail)),
            Err(e) => Ended::Failed(e.to_string()),
        };
        // If the loop is gone, nobody is waiting.
        let _ = proxy.send_event(ended);
    });
    Ok(())
}

/// `exit_set(1)` is an answer and `error: ...` with status 1 a failure, so 1 alone does not say.
fn ended(code: Option<i32>, stderr: &str) -> Ended {
    let error = stderr
        .rfind("\nerror: ")
        .map(|i| i + 1)
        .or_else(|| stderr.starts_with("error: ").then_some(0))
        .map(|i| stderr[i + "error: ".len()..].trim());
    match (code, error) {
        (Some(1), Some(e)) => Ended::Failed(e.to_string()),
        (Some(code), _) => match u8::try_from(code) {
            Ok(code) if code <= binaric::ir::MAX_EXIT_CODE as u8 => Ended::Returned(code),
            _ => Ended::Failed(format!("the app crashed (status {code})")),
        },
        (None, _) => Ended::Failed("the app was stopped or crashed".to_string()),
    }
}

struct Launcher {
    sheet: Sheet,
    size: (u32, u32),
    proxy: EventLoopProxy<Ended>,
    surface: Option<Surface>,
    renderer: Renderer,
    images: ImageStore,
    clipboard: Option<DesktopClipboard>,
    shown_at: Instant,
    /// The app is running and the sheet is hidden.
    running: bool,
    cursor: (i32, i32),
    /// What the button went down on: a click has to end where it began.
    pressed: Option<Action>,
    modifiers: ModifiersState,
    outcome: Result<u8, String>,
}

impl Launcher {
    fn redraw(&self) {
        if let Some(s) = &self.surface {
            s.window.request_redraw();
        }
    }

    fn clipboard(&mut self) -> Result<&mut DesktopClipboard, String> {
        // Kept open: on X11 and Wayland the text is gone once its owner is.
        if self.clipboard.is_none() {
            self.clipboard = Some(DesktopClipboard::open()?);
        }
        self.clipboard
            .as_mut()
            .ok_or_else(|| "no clipboard".to_string())
    }

    fn act(&mut self, event_loop: &ActiveEventLoop, action: Action) {
        match self.sheet.act(action) {
            Effect::None => {}
            Effect::Close => event_loop.exit(),
            Effect::Run(args) => match start(&args, self.proxy.clone()) {
                Ok(()) => {
                    self.running = true;
                    self.surface = None;
                }
                Err(e) => self.sheet.say(e, true),
            },
            Effect::Copy(text) => {
                let copied = self.clipboard().and_then(|c| {
                    c.set_text(&text)
                        .map_err(|_| "cannot write to the clipboard".to_string())
                });
                match copied {
                    Ok(()) => self
                        .sheet
                        .say("Copied. Paste it before you close this window.", false),
                    Err(e) => self.sheet.say(e, true),
                }
            }
            Effect::Terminal => {
                let opened = match (self.sheet.preflight(), self.sheet.root()) {
                    (Some(pre), Some(root)) => terminal::open(pre, root),
                    _ => Ok(()),
                };
                if let Err(e) = opened {
                    self.sheet.say(e, true);
                }
            }
        }
        self.redraw();
    }

    fn key(&mut self, event_loop: &ActiveEventLoop, key: &Key, text: Option<&str>) {
        let command = self.modifiers.control_key() || self.modifiers.super_key();
        match key {
            Key::Named(NamedKey::Tab) => self.sheet.move_focus(self.modifiers.shift_key()),
            Key::Named(NamedKey::Backspace) => self.sheet.erase(command),
            Key::Named(NamedKey::Escape | NamedKey::Enter) if self.sheet.editing() => {
                self.sheet.stop_editing();
            }
            Key::Named(NamedKey::Escape) => return self.act(event_loop, Action::Close),
            Key::Named(NamedKey::PageDown) => self.sheet.scroll_by(300),
            Key::Named(NamedKey::PageUp) => self.sheet.scroll_by(-300),
            Key::Named(NamedKey::ArrowDown) => self.sheet.scroll_by(40),
            Key::Named(NamedKey::ArrowUp) => self.sheet.scroll_by(-40),
            Key::Named(NamedKey::Enter | NamedKey::Space) if !self.sheet.editing() => {
                if let Some(action) = self.sheet.focused().filter(|_| self.settled()) {
                    return self.act(event_loop, action);
                }
            }
            Key::Character(c) if command && c.eq_ignore_ascii_case("v") => {
                if self.sheet.editing() {
                    let pasted = self.clipboard().ok().and_then(|c| c.get_text().ok());
                    self.sheet.type_text(pasted.unwrap_or_default().trim());
                }
            }
            _ if self.modifiers.control_key() && !self.modifiers.alt_key() => {}
            _ => self.sheet.type_text(text.unwrap_or_default()),
        }
        self.redraw();
    }

    fn settled(&self) -> bool {
        self.shown_at.elapsed() >= SETTLE
    }
}

impl ApplicationHandler<Ended> for Launcher {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.surface.is_some() || self.running {
            return;
        }
        match Surface::open(event_loop, &self.sheet.title(), self.size, false) {
            Ok(s) => {
                s.window
                    .set_min_inner_size(Some(LogicalSize::new(480, 360)));
                self.surface = Some(s);
                self.shown_at = Instant::now();
                self.pressed = None;
                self.redraw();
            }
            Err(e) => {
                self.outcome = Err(e);
                event_loop.exit();
            }
        }
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, ended: Ended) {
        self.running = false;
        match ended {
            Ended::Returned(code) => {
                self.outcome = Ok(code);
                event_loop.exit();
            }
            Ended::Failed(why) => {
                eprintln!("[binaric-launcher] {why}");
                self.sheet.say(format!("The app stopped: {why}"), true);
                self.outcome = Ok(1);
                self.resumed(event_loop);
            }
        }
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        // The old window can still have events queued when a new one replaces it.
        if self.surface.as_ref().is_none_or(|s| s.window.id() != id) {
            return;
        }
        match event {
            WindowEvent::CloseRequested | WindowEvent::Destroyed => event_loop.exit(),
            WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } => self.redraw(),
            WindowEvent::RedrawRequested => {
                if let Some(s) = &mut self.surface {
                    let (w, h, _) = s.size();
                    let frame = self.sheet.frame(&mut self.renderer, (w, h));
                    if let Err(e) = s.draw(&mut self.renderer, &frame, &self.images) {
                        eprintln!("[binaric-launcher] draw failed: {e}");
                    }
                }
            }
            WindowEvent::ModifiersChanged(m) => self.modifiers = m.state(),
            WindowEvent::CursorMoved { position, .. } => {
                let Some(s) = &self.surface else { return };
                let p = position.to_logical::<f64>(s.window.scale_factor());
                self.cursor = (p.x.floor() as i32, p.y.floor() as i32);
                self.sheet.hover(self.cursor);
                self.redraw();
            }
            WindowEvent::MouseInput {
                state,
                button: MouseButton::Left,
                ..
            } => {
                let on = self.sheet.hit(self.cursor);
                if state == ElementState::Pressed {
                    self.pressed = on.filter(|_| self.settled());
                } else if let Some(action) = self.pressed.take().filter(|p| Some(p) == on.as_ref())
                {
                    self.act(event_loop, action);
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let Some(s) = &self.surface else { return };
                let (_, dy_x10) = scroll_delta(delta, s.window.scale_factor());
                self.sheet.scroll_by((dy_x10 / 10) as i32);
                self.redraw();
            }
            WindowEvent::KeyboardInput { event, .. } if event.state == ElementState::Pressed => {
                self.key(event_loop, &event.logical_key, event.text.as_deref());
            }
            WindowEvent::Ime(Ime::Commit(text)) => {
                self.sheet.type_text(&text);
                self.redraw();
            }
            WindowEvent::DroppedFile(path) => {
                if path.is_dir() {
                    if self.sheet.wants_folder() {
                        self.sheet.act(Action::Page(view::Page::Root));
                        self.sheet.set_folder(&path);
                    }
                } else {
                    let loaded = inspect::preflight(&path, &Places::user());
                    self.sheet = Sheet::new(Some(loaded), grants::default_dir());
                    self.pressed = None;
                    self.shown_at = Instant::now();
                    if let Some(s) = &self.surface {
                        s.window.set_title(&self.sheet.title());
                    }
                }
                self.redraw();
            }
            _ => {}
        }
    }
}

fn open_window(sheet: Sheet, size: (u32, u32)) -> Result<u8, String> {
    let event_loop = EventLoop::<Ended>::with_user_event()
        .build()
        .map_err(|e| format!("cannot open a window (is there a display?): {e}"))?;
    let mut launcher = Launcher {
        sheet,
        size,
        proxy: event_loop.create_proxy(),
        surface: None,
        renderer: Renderer::with_database(font_database(FontMode::System)),
        images: ImageStore::default(),
        clipboard: None,
        shown_at: Instant::now(),
        running: false,
        cursor: (-1, -1),
        pressed: None,
        modifiers: ModifiersState::empty(),
        outcome: Ok(0),
    };
    event_loop
        .run_app(&mut launcher)
        .map_err(|e| format!("window system error: {e}"))?;
    launcher.outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_is_an_answer_and_an_error_is_a_failure() {
        let failed = |code, err| match ended(code, err) {
            Ended::Failed(why) => Some(why),
            Ended::Returned(_) => None,
        };
        assert!(matches!(ended(Some(0), ""), Ended::Returned(0)));
        assert!(matches!(ended(Some(125), ""), Ended::Returned(125)));
        // exit_set(1), and then a refusal with the same status.
        assert_eq!(failed(Some(1), "[binaric-ui] effects=[ui]\n"), None);
        assert_eq!(
            failed(Some(1), "[binaric-ui] x\nerror: out of fuel\n").as_deref(),
            Some("out of fuel")
        );
        assert_eq!(failed(Some(1), "error: no\n").as_deref(), Some("no"));
        // A panic, a signal and a Windows crash.
        assert!(failed(Some(134), "").is_some());
        assert!(failed(None, "").is_some());
        assert!(failed(Some(-1_073_741_819), "").is_some());
    }
}
