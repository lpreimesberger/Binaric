//! Fonts loaded by the program (v0.24): validation and the bounded store.
//!
//! Font bytes are untrusted. A face is accepted only if every parser the renderer later uses
//! accepts it, and it is only ever found through its id: the names inside the file are never
//! read, so a font cannot pass itself off as a built-in or as another loaded font.

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use binaric::ui::{font_load_request, probe_font, FontTable, EINVAL};
use cosmic_text::skrifa::raw::TableProvider;
use cosmic_text::skrifa::{FontRef, MetadataProvider};
use cosmic_text::{fontdb, Font, Weight};

/// The family of the one loaded face in a font database. The file's own names are not used.
pub(crate) const FAMILY: &str = "Binaric UI Loaded Font";

/// Color and bitmap glyph tables. Their images have sizes of the file's choosing, so they are
/// blanked and a loaded face draws as plain outlines.
const COLOR_TABLES: [&[u8]; 7] = [
    b"COLR", b"CPAL", b"CBDT", b"CBLC", b"sbix", b"EBDT", b"EBLC",
];

/// One accepted face.
pub struct LoadedFont {
    data: Arc<Vec<u8>>,
    index: u32,
    /// A character the face has a glyph for, used to lay out a sample line.
    pub(crate) probe: char,
}

impl LoadedFont {
    /// `None` if the bytes are not a usable TrueType or OpenType outline face.
    fn parse(data: &[u8], index: u32) -> Option<Self> {
        let directory = probe_font(data, index).ok()?;
        let mut data = data.to_vec();
        blank_color_tables(&mut data, directory);
        // The parsers are meant to be total; a panic on hostile bytes is still a refusal.
        catch_unwind(AssertUnwindSafe(move || {
            let face = FontRef::from_index(&data, index).ok()?;
            let units = face.head().ok()?.units_per_em();
            if !(16..=16384).contains(&units) {
                return None;
            }
            face.outline_glyphs().format()?;
            let charmap = face.charmap();
            let has = |c: &char| charmap.map(*c).is_some_and(|glyph| glyph.to_u32() != 0);
            let probe = ['x', 'H', '0'].into_iter().find(has).or_else(|| {
                charmap
                    .mappings()
                    .filter_map(|(code, _)| char::from_u32(code))
                    .find(|c| c.is_alphanumeric() && has(c))
            });
            let font = LoadedFont {
                data: Arc::new(data),
                index,
                probe: probe.unwrap_or('x'),
            };
            // What cosmic-text itself builds before it can shape with a face.
            let mut db = fontdb::Database::new();
            db.push_face_info(font.face_info());
            let id = db.faces().next()?.id;
            Font::new(&db, id, Weight::NORMAL)?;
            Some(font)
        }))
        .ok()
        .flatten()
    }

    /// Raw bytes and face index for reading OpenType line-metric tables directly.
    pub(crate) fn raw_face(&self) -> (&[u8], u32) {
        (&self.data, self.index)
    }

    /// The database entry: a regular upright face under a fixed private family.
    pub(crate) fn face_info(&self) -> fontdb::FaceInfo {
        fontdb::FaceInfo {
            id: fontdb::ID::dummy(),
            source: fontdb::Source::Binary(self.data.clone()),
            index: self.index,
            families: vec![(FAMILY.to_string(), fontdb::Language::English_UnitedStates)],
            post_script_name: FAMILY.to_string(),
            style: fontdb::Style::Normal,
            weight: Weight::NORMAL,
            stretch: fontdb::Stretch::Normal,
            monospaced: false,
        }
    }
}

/// Points the color table records of the face at `directory` at nothing. [`probe_font`] has
/// checked that the directory is in bounds.
fn blank_color_tables(data: &mut [u8], directory: usize) {
    let tables = usize::from(u16::from_be_bytes([
        data[directory + 4],
        data[directory + 5],
    ]));
    let records = &mut data[directory + 12..directory + 12 + tables * 16];
    for record in records.as_chunks_mut::<16>().0 {
        if COLOR_TABLES.contains(&&record[..4]) {
            record[8..].fill(0);
        }
    }
}

/// The loaded fonts a frame may draw with, by id. Cheap to clone and immutable, so a frame
/// carries the fonts it was accepted with to the thread that draws it.
pub type FontSet = Arc<BTreeMap<u16, Arc<LoadedFont>>>;

/// The loaded fonts of one window.
#[derive(Default)]
pub struct FontStore {
    table: FontTable<Arc<LoadedFont>>,
    set: FontSet,
}

impl FontStore {
    pub fn load(&mut self, data: &[u8], face_index: u32) -> Result<u16, i64> {
        font_load_request(data.len(), face_index.into())?;
        let font = LoadedFont::parse(data, face_index).ok_or(EINVAL)?;
        let id = self.table.insert(data.len(), Arc::new(font))?;
        self.refresh();
        Ok(id)
    }

    pub fn free(&mut self, font_id: i64) -> Result<(), i64> {
        self.table.remove(font_id)?;
        self.refresh();
        Ok(())
    }

    fn refresh(&mut self) {
        self.set = Arc::new(self.table.iter().map(|(id, f)| (id, f.clone())).collect());
    }

    /// The live fonts now.
    pub fn set(&self) -> FontSet {
        self.set.clone()
    }

    /// The font id if it is built in or live.
    pub fn live_id(&self, font_id: i64) -> Option<u16> {
        self.table.live_id(font_id)
    }

    /// `ENOENT` if any `DrawText` names a font that is not live.
    pub fn check_draws(&self, cmds: &[binaric::bui::Cmd]) -> Result<(), i64> {
        self.table.check_draws(cmds)
    }
}
