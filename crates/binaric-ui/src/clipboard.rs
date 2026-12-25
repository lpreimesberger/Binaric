//! Clipboard backends behind `Cap<Clipboard>`.
//!
//! The live shell keeps one `arboard::Clipboard` for the process, because on X11 and Wayland
//! the contents disappear when the owner drops. Headless screenshot runs use [`MemoryClipboard`].

use binaric::ui::ClipboardHost;

const ENOENT: i64 = 2;
const EIO: i64 = 5;

/// In-memory clipboard for `--screenshot`. `None` or empty text reads as `ENOENT`.
#[derive(Debug, Default)]
pub struct MemoryClipboard {
    text: Option<String>,
}

impl MemoryClipboard {
    pub fn seeded(text: Option<String>) -> Self {
        Self {
            text: text.filter(|s| !s.is_empty()),
        }
    }
}

impl ClipboardHost for MemoryClipboard {
    fn get_text(&mut self) -> Result<String, i64> {
        match &self.text {
            Some(text) if !text.is_empty() => Ok(text.clone()),
            _ => Err(ENOENT),
        }
    }

    fn set_text(&mut self, text: &str) -> Result<(), i64> {
        self.text = Some(text.to_string());
        Ok(())
    }
}

/// The desktop clipboard. The `arboard::Clipboard` stays alive for the life of this backend.
pub struct DesktopClipboard {
    inner: arboard::Clipboard,
}

impl DesktopClipboard {
    pub fn open() -> Result<Self, String> {
        arboard::Clipboard::new()
            .map(|inner| Self { inner })
            .map_err(|e| format!("cannot open the clipboard: {e}"))
    }
}

impl ClipboardHost for DesktopClipboard {
    fn get_text(&mut self) -> Result<String, i64> {
        match self.inner.get_text() {
            Ok(text) if !text.is_empty() => Ok(text),
            Ok(_) | Err(arboard::Error::ContentNotAvailable) => Err(ENOENT),
            Err(_) => Err(EIO),
        }
    }

    fn set_text(&mut self, text: &str) -> Result<(), i64> {
        self.inner.set_text(text.to_string()).map_err(|_| EIO)
    }
}
