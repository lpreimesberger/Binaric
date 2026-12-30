//! `--screenshot`: runs an app against a scripted window, with no display and no winit, and
//! renders the last frame it presented. The window scale is 1.
//!
//! Time is scripted too: `(cap mono)` reads a clock that starts at 0 and advances only by each
//! event's `delay_ms`, or by the poll timeout when a `none` event stands for a wait that timed
//! out. With `--trace` the run is recorded as JSON, with `--frames` every frame as a PNG.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Value};

use binaric::bui::Cmd;
use binaric::ui::{
    FontLineMetrics, FontMetrics, ImageCreate, ImageEncode, ImageLoad, ImageStat, UiEvent, UiHost,
    EACCES, ENOENT,
};

use crate::app::{App, Engine, Fullscreen};
use crate::events::{event_to_json, ScriptEvent};
use crate::fonts::{FontSet, FontStore};
use crate::images::ImageStore;
use crate::render::{to_png, FontMode, Pixmap, Renderer, MAX_CANVAS};

/// The fuel budget of a screenshot run, so a looping app cannot hang CI.
pub const DEFAULT_FUEL: u64 = 10_000_000;

#[derive(Default)]
struct Shown {
    /// The last accepted frame and the fonts it was accepted with.
    frame: Option<(Vec<Cmd>, FontSet)>,
    size: (u32, u32),
}

/// What `--trace` and `--frames` ask a screenshot run to keep.
#[derive(Debug, Clone, Default)]
pub struct Record {
    /// Keep the ordered trace returned in [`Screenshot::trace`].
    pub trace: bool,
    /// Write every presented frame here as `frame_0001.png`, `frame_0002.png`, ...
    pub frames: Option<PathBuf>,
}

/// A finished screenshot run.
pub struct Screenshot {
    /// The last presented frame.
    pub pixmap: Pixmap,
    /// The trace, when [`Record::trace`] was set.
    pub trace: Option<Vec<Value>>,
    /// The app's `exit_set` status, 0 if it set none.
    pub exit_code: u8,
}

#[derive(Default)]
struct Recorder {
    record: Record,
    entries: Vec<Value>,
    frames: u32,
    /// The first failure writing a frame; the run reports it.
    error: Option<String>,
}

impl Recorder {
    fn active(&self) -> bool {
        self.record.trace || self.record.frames.is_some()
    }

    fn log(&mut self, entry: Value) {
        if self.record.trace {
            self.entries.push(entry);
        }
    }
}

struct ScriptedHost {
    events: VecDeque<ScriptEvent>,
    renderer: Renderer,
    shown: Arc<Mutex<Shown>>,
    images: Arc<Mutex<ImageStore>>,
    fonts: FontStore,
    allow_fullscreen: bool,
    fullscreen: bool,
    /// The scripted monotonic clock, in milliseconds.
    clock_ms: i64,
    recorder: Arc<Mutex<Recorder>>,
}

fn images(store: &Mutex<ImageStore>) -> std::sync::MutexGuard<'_, ImageStore> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ScriptedHost {
    fn shown(&self) -> std::sync::MutexGuard<'_, Shown> {
        self.shown.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn recorder(&self) -> std::sync::MutexGuard<'_, Recorder> {
        self.recorder.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn log(&self, entry: Value) {
        self.recorder().log(entry);
    }

    /// Renders an accepted frame for the trace (size and pixel hash) and `--frames`.
    fn record_frame(&mut self, frame: &[Cmd]) {
        let mut rec = self.recorder.lock().unwrap_or_else(PoisonError::into_inner);
        if !rec.active() {
            return;
        }
        rec.frames += 1;
        let n = rec.frames;
        let (w, h) = self
            .shown
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .size;
        let pixmap = {
            let store = images(&self.images);
            self.renderer.render_with(frame, w, h, 1.0, &store)
        };
        let Some(pixmap) = pixmap else {
            rec.log(json!({"op": "present", "frame": n, "w": w, "h": h, "error": "cannot render"}));
            return;
        };
        rec.log(json!({
            "op": "present",
            "frame": n,
            "w": w,
            "h": h,
            "blake3": binaric::ui::blake3_hex(pixmap.data()),
        }));
        if let Some(dir) = rec.record.frames.clone() {
            let path = dir.join(format!("frame_{n:04}.png"));
            let written = to_png(&pixmap).and_then(|png| {
                std::fs::write(&path, png)
                    .map_err(|e| format!("failed to write '{}': {e}", path.display()))
            });
            if let Err(e) = written {
                rec.error.get_or_insert(e);
            }
        }
    }

    /// Delivers a fullscreen change: the app hears it first, then the resize a real switch
    /// would bring (pushed in reverse, at the front of the queue).
    fn switch_fullscreen(&mut self, enabled: bool) {
        self.fullscreen = enabled;
        self.log(json!({"op": "fullscreen_changed", "fullscreen": enabled}));
        let (w, h, scale_x1000) = self.size();
        self.events
            .push_front(UiEvent::RedrawRequested { w, h }.into());
        self.events
            .push_front(UiEvent::Resized { w, h, scale_x1000 }.into());
        self.events.push_front(
            UiEvent::FullscreenChanged {
                fullscreen: enabled,
            }
            .into(),
        );
    }
}

impl UiHost for ScriptedHost {
    fn size(&mut self) -> (i64, i64, i64) {
        let (w, h) = self.shown().size;
        (w.into(), h.into(), 1000)
    }

    fn set_title(&mut self, title: &str) -> Result<(), i64> {
        self.log(json!({"op": "title", "title": title}));
        Ok(())
    }

    fn measure_text(
        &mut self,
        font_id: u16,
        size_px: u16,
        max_w_px: Option<u32>,
        text: &str,
    ) -> (i64, i64) {
        self.renderer.measure_text(font_id, size_px, max_w_px, text)
    }

    fn present(&mut self, frame: Vec<Cmd>) -> Result<(), i64> {
        let checked = self
            .fonts
            .check_draws(&frame)
            .and_then(|()| images(&self.images).check_draws(&frame));
        if let Err(errno) = checked {
            self.log(json!({"op": "present", "errno": errno}));
            return Err(errno);
        }
        self.record_frame(&frame);
        self.shown().frame = Some((frame, self.fonts.set()));
        Ok(())
    }

    fn image_stat(&mut self, data: &[u8]) -> ImageStat {
        images(&self.images).stat(data)
    }

    fn image_load(&mut self, data: &[u8], max_w: i64, max_h: i64) -> ImageLoad {
        let out = images(&self.images).load(data, max_w, max_h);
        self.log(json!({"op": "image_load", "bytes": data.len(), "result": format!("{out:?}")}));
        out
    }

    fn image_create(&mut self, w: i64, h: i64, rgba: i64) -> ImageCreate {
        let out = images(&self.images).create(w, h, rgba);
        self.log(json!({"op": "image_create", "w": w, "h": h, "result": format!("{out:?}")}));
        out
    }

    fn image_encode_png(&mut self, img_id: i64) -> ImageEncode {
        images(&self.images).encode_png(img_id)
    }

    fn image_free(&mut self, img_id: i64) -> (bool, i64) {
        let (ok, err) = images(&self.images).free(img_id);
        self.log(json!({"op": "image_free", "id": img_id, "ok": ok, "errno": err}));
        (ok, err)
    }

    fn image_render(&mut self, img_id: i64, _frame: &[u8], cmds: Vec<Cmd>) -> Result<(), i64> {
        self.fonts.check_draws(&cmds)?;
        images(&self.images).render_into(img_id, &cmds, &mut self.renderer)
    }

    fn image_live(&mut self, img_id: u32) -> bool {
        images(&self.images).contains(img_id)
    }

    fn font_load(&mut self, data: &[u8], face_index: u32) -> Result<u16, i64> {
        let loaded = self.fonts.load(data, face_index);
        self.log(match loaded {
            Ok(id) => json!({"op": "font_load", "bytes": data.len(), "face": face_index, "id": id}),
            Err(e) => {
                json!({"op": "font_load", "bytes": data.len(), "face": face_index, "errno": e})
            }
        });
        let id = loaded?;
        self.renderer.set_fonts(&self.fonts.set());
        Ok(id)
    }

    fn font_free(&mut self, font_id: i64) -> Result<(), i64> {
        let freed = self.fonts.free(font_id);
        self.log(match freed {
            Ok(()) => json!({"op": "font_free", "id": font_id}),
            Err(e) => json!({"op": "font_free", "id": font_id, "errno": e}),
        });
        freed?;
        self.renderer.set_fonts(&self.fonts.set());
        Ok(())
    }

    fn font_metrics(&mut self, font_id: i64, size_px: u16) -> Result<FontMetrics, i64> {
        let id = self.fonts.live_id(font_id).ok_or(ENOENT)?;
        self.renderer.font_metrics(id, size_px).ok_or(ENOENT)
    }

    fn measure_text_fx(
        &mut self,
        font_id: u16,
        size_64: u16,
        max_w_px: Option<f32>,
        text: &str,
    ) -> (i64, i64) {
        if self.fonts.live_id(font_id.into()).is_none() {
            return (0, 0);
        }
        self.renderer
            .measure_text_fx(font_id, size_64, max_w_px, text)
    }

    fn text_advances(&mut self, font_id: i64, size_64: u16, text: &str) -> Result<Vec<u8>, i64> {
        let id = self.fonts.live_id(font_id).ok_or(ENOENT)?;
        self.renderer.text_advances(id, size_64, text).ok_or(ENOENT)
    }

    fn font_line_metrics(&mut self, font_id: i64, size_64: u16) -> Result<FontLineMetrics, i64> {
        let id = self.fonts.live_id(font_id).ok_or(ENOENT)?;
        self.renderer.font_line_metrics(id, size_64).ok_or(ENOENT)
    }

    /// There is no screen to fill, so the size stays; the app sees the events of a real switch.
    fn set_fullscreen(&mut self, enabled: bool) -> Result<(), i64> {
        let result = if enabled && !self.allow_fullscreen {
            Err(EACCES)
        } else {
            Ok(())
        };
        self.log(match result {
            Ok(()) => json!({"op": "fullscreen_request", "enabled": enabled}),
            Err(e) => json!({"op": "fullscreen_request", "enabled": enabled, "errno": e}),
        });
        result?;
        if enabled != self.fullscreen {
            self.switch_fullscreen(enabled);
        }
        Ok(())
    }

    fn poll_event(&mut self, timeout_ms: i64) -> UiEvent {
        self.log(json!({"op": "poll", "timeout_ms": timeout_ms, "t_ms": self.clock_ms}));
        let event = match self.events.pop_front() {
            None => UiEvent::CloseRequested,
            Some(ScriptEvent { event, delay_ms }) => {
                let waited = match (delay_ms, &event) {
                    (Some(d), _) => d,
                    (None, UiEvent::NoEvent) => timeout_ms.max(0),
                    (None, _) => 0,
                };
                self.clock_ms = self.clock_ms.saturating_add(waited);
                match event {
                    UiEvent::Resized { w, h, scale_x1000 } => {
                        let side = |v: i64| v.clamp(1, i64::from(MAX_CANVAS)) as u32;
                        self.shown().size = (side(w), side(h));
                        UiEvent::Resized { w, h, scale_x1000 }
                    }
                    UiEvent::RedrawRequested { w: 0, h: 0 } => {
                        let (w, h) = self.shown().size;
                        UiEvent::RedrawRequested {
                            w: w.into(),
                            h: h.into(),
                        }
                    }
                    UiEvent::FullscreenChanged { fullscreen } => {
                        // A scripted change by the window system (or the exit chord).
                        self.fullscreen = fullscreen;
                        UiEvent::FullscreenChanged { fullscreen }
                    }
                    event => event,
                }
            }
        };
        let mut entry = event_to_json(&event);
        if let Value::Object(map) = &mut entry {
            map.insert("op".into(), "event".into());
            map.insert("t_ms".into(), self.clock_ms.into());
        }
        self.log(entry);
        event
    }

    fn mono_now_ns(&mut self) -> Option<i64> {
        self.log(json!({"op": "mono", "t_ms": self.clock_ms}));
        Some(self.clock_ms.saturating_mul(1_000_000))
    }
}

/// The script used without `--events`; polls after it see close requested.
pub fn default_events() -> Vec<ScriptEvent> {
    vec![
        UiEvent::RedrawRequested { w: 0, h: 0 }.into(),
        UiEvent::CloseRequested.into(),
    ]
}

/// Runs `app` in a `width` x `height` window until it returns and renders its last frame.
/// An app that fails, or presents nothing, is an error.
#[allow(clippy::too_many_arguments)]
pub fn screenshot(
    app: &App,
    engine: Engine,
    fuel: u64,
    (width, height): (u32, u32),
    events: Vec<ScriptEvent>,
    fonts: FontMode,
    clipboard: Option<String>,
    record: Record,
) -> Result<Screenshot, String> {
    let shown = Arc::new(Mutex::new(Shown {
        frame: None,
        size: (width, height),
    }));
    if let Some(dir) = &record.frames {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create --frames '{}': {e}", dir.display()))?;
    }
    let recorder = Arc::new(Mutex::new(Recorder {
        record,
        ..Recorder::default()
    }));
    let db = crate::render::font_database(fonts);
    let store = Arc::new(Mutex::new(ImageStore::default()));
    let host = ScriptedHost {
        events: events.into(),
        renderer: Renderer::with_database(db.clone()),
        shown: Arc::clone(&shown),
        images: Arc::clone(&store),
        fonts: FontStore::default(),
        allow_fullscreen: app.fullscreen() != Fullscreen::Denied,
        fullscreen: false,
        clock_ms: 0,
        recorder: Arc::clone(&recorder),
    };
    let clip = app.clipboard_granted().then(|| {
        Box::new(crate::clipboard::MemoryClipboard::seeded(clipboard))
            as Box<dyn binaric::ui::ClipboardHost>
    });
    let ran = app.run(engine, fuel, Box::new(host), clip);
    let mut rec = recorder.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(e) = rec.error.take() {
        return Err(e);
    }
    let trace = rec.record.trace.then(|| std::mem::take(&mut rec.entries));
    drop(rec);
    let exit_code = ran?;
    let shown = shown.lock().unwrap_or_else(PoisonError::into_inner);
    let (frame, fonts) = shown
        .frame
        .as_ref()
        .ok_or_else(|| "the app returned without presenting a frame".to_string())?;
    let (w, h) = shown.size;
    let store = images(&store);
    let mut renderer = Renderer::with_database(db);
    renderer.set_fonts(fonts);
    let pixmap = renderer
        .render_with(frame, w, h, 1.0, &store)
        .ok_or_else(|| format!("cannot render a {w}x{h} frame"))?;
    Ok(Screenshot {
        pixmap,
        trace,
        exit_code,
    })
}
