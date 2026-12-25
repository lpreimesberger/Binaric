//! `--screenshot`: runs an app against a scripted window, with no display and no winit, and
//! renders the last frame it presented. The window scale is 1.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use binaric::bui::Cmd;
use binaric::ui::{
    FontMetrics, ImageCreate, ImageEncode, ImageLoad, ImageStat, UiEvent, UiHost, EACCES, ENOENT,
};

use crate::app::{App, Engine, Fullscreen};
use crate::fonts::{FontSet, FontStore};
use crate::images::ImageStore;
use crate::render::{FontMode, Pixmap, Renderer, MAX_CANVAS};

/// The fuel budget of a screenshot run, so a looping app cannot hang CI.
pub const DEFAULT_FUEL: u64 = 10_000_000;

#[derive(Default)]
struct Shown {
    /// The last accepted frame and the fonts it was accepted with.
    frame: Option<(Vec<Cmd>, FontSet)>,
    size: (u32, u32),
}

struct ScriptedHost {
    events: VecDeque<UiEvent>,
    renderer: Renderer,
    shown: Arc<Mutex<Shown>>,
    images: Arc<Mutex<ImageStore>>,
    fonts: FontStore,
    allow_fullscreen: bool,
    fullscreen: bool,
}

fn images(store: &Mutex<ImageStore>) -> std::sync::MutexGuard<'_, ImageStore> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ScriptedHost {
    fn shown(&self) -> std::sync::MutexGuard<'_, Shown> {
        self.shown.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl UiHost for ScriptedHost {
    fn size(&mut self) -> (i64, i64, i64) {
        let (w, h) = self.shown().size;
        (w.into(), h.into(), 1000)
    }

    fn set_title(&mut self, _title: &str) -> Result<(), i64> {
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
        self.fonts.check_draws(&frame)?;
        images(&self.images).check_draws(&frame)?;
        self.shown().frame = Some((frame, self.fonts.set()));
        Ok(())
    }

    fn image_stat(&mut self, data: &[u8]) -> ImageStat {
        images(&self.images).stat(data)
    }

    fn image_load(&mut self, data: &[u8], max_w: i64, max_h: i64) -> ImageLoad {
        images(&self.images).load(data, max_w, max_h)
    }

    fn image_create(&mut self, w: i64, h: i64, rgba: i64) -> ImageCreate {
        images(&self.images).create(w, h, rgba)
    }

    fn image_encode_png(&mut self, img_id: i64) -> ImageEncode {
        images(&self.images).encode_png(img_id)
    }

    fn image_free(&mut self, img_id: i64) -> (bool, i64) {
        images(&self.images).free(img_id)
    }

    fn image_render(&mut self, img_id: i64, _frame: &[u8], cmds: Vec<Cmd>) -> Result<(), i64> {
        self.fonts.check_draws(&cmds)?;
        images(&self.images).render_into(img_id, &cmds, &mut self.renderer)
    }

    fn image_live(&mut self, img_id: u32) -> bool {
        images(&self.images).contains(img_id)
    }

    fn font_load(&mut self, data: &[u8], face_index: u32) -> Result<u16, i64> {
        let id = self.fonts.load(data, face_index)?;
        self.renderer.set_fonts(&self.fonts.set());
        Ok(id)
    }

    fn font_free(&mut self, font_id: i64) -> Result<(), i64> {
        self.fonts.free(font_id)?;
        self.renderer.set_fonts(&self.fonts.set());
        Ok(())
    }

    fn font_metrics(&mut self, font_id: i64, size_px: u16) -> Result<FontMetrics, i64> {
        let id = self.fonts.live_id(font_id).ok_or(ENOENT)?;
        self.renderer.font_metrics(id, size_px).ok_or(ENOENT)
    }

    /// There is no screen to fill, so the size stays; the app sees the events of a real switch.
    fn set_fullscreen(&mut self, enabled: bool) -> Result<(), i64> {
        if enabled && !self.allow_fullscreen {
            return Err(EACCES);
        }
        if enabled != self.fullscreen {
            self.fullscreen = enabled;
            let (w, h, scale_x1000) = self.size();
            self.events.push_front(UiEvent::RedrawRequested { w, h });
            self.events
                .push_front(UiEvent::Resized { w, h, scale_x1000 });
        }
        Ok(())
    }

    fn poll_event(&mut self, _timeout_ms: i64) -> UiEvent {
        match self.events.pop_front() {
            None => UiEvent::CloseRequested,
            Some(UiEvent::Resized { w, h, scale_x1000 }) => {
                let side = |v: i64| v.clamp(1, i64::from(MAX_CANVAS)) as u32;
                self.shown().size = (side(w), side(h));
                UiEvent::Resized { w, h, scale_x1000 }
            }
            Some(UiEvent::RedrawRequested { w: 0, h: 0 }) => {
                let (w, h) = self.shown().size;
                UiEvent::RedrawRequested {
                    w: w.into(),
                    h: h.into(),
                }
            }
            Some(event) => event,
        }
    }
}

/// The script used without `--events`; polls after it see close requested.
pub fn default_events() -> Vec<UiEvent> {
    vec![
        UiEvent::RedrawRequested { w: 0, h: 0 },
        UiEvent::CloseRequested,
    ]
}

/// Runs `app` in a `width` x `height` window until it returns and renders its last frame.
/// An app that fails, or presents nothing, is an error.
pub fn screenshot(
    app: &App,
    engine: Engine,
    fuel: u64,
    (width, height): (u32, u32),
    events: Vec<UiEvent>,
    fonts: FontMode,
    clipboard: Option<String>,
) -> Result<Pixmap, String> {
    let shown = Arc::new(Mutex::new(Shown {
        frame: None,
        size: (width, height),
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
    };
    let clip = app.clipboard_granted().then(|| {
        Box::new(crate::clipboard::MemoryClipboard::seeded(clipboard))
            as Box<dyn binaric::ui::ClipboardHost>
    });
    app.run(engine, fuel, Box::new(host), clip)?;
    let shown = shown.lock().unwrap_or_else(PoisonError::into_inner);
    let (frame, fonts) = shown
        .frame
        .as_ref()
        .ok_or_else(|| "the app returned without presenting a frame".to_string())?;
    let (w, h) = shown.size;
    let store = images(&store);
    let mut renderer = Renderer::with_database(db);
    renderer.set_fonts(fonts);
    renderer
        .render_with(frame, w, h, 1.0, &store)
        .ok_or_else(|| format!("cannot render a {w}x{h} frame"))
}
