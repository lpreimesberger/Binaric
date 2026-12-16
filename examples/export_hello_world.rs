// Copyright (c) 2026 Creative Artistic Technology Camp

//! Regenerates the canonical "Hello, world" sample fixtures:
//!
//!   - `tools/samples/hello_world.bnr`   (portable single-file bundle)
//!   - `tools/samples/hello_world.sexpr` (lossless human projection)
//!
//! The program is `hello_loop` — Binaric's smallest IO demo. It threads a
//! linear `Cap<Stdout>` through an outer `gamma` and an inner `theta` loop,
//! printing "hello" for even iterations and "world" for odd iterations.
//!
//! Run with:
//!   cargo run --example export_hello_world
//!   cargo run --bin binaric-runtime -- run tools/samples/hello_world.bnr 3

use binaric::bundle::Bundle;
use binaric::edit::Editor;
use binaric::hello_loop_trace;
use binaric::sexpr::print_program;
use binaric::store::Store;

fn main() {
    let (_, committed) =
        Editor::replay_trace(&hello_loop_trace()).expect("replay hello_loop synthesis trace");

    let store_dir =
        std::env::temp_dir().join(format!("binaric_hello_world_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&store_dir);
    let store = Store::open(&store_dir).expect("open temporary store");
    let hash = store.put(&committed).expect("store committed program");
    store
        .bind_name("hello_world", hash)
        .expect("bind root name");

    let (bytes, bundle) = Bundle::export_from_store(
        &store,
        &["hello_world".to_string()],
        false,
        Some("Hello, world from Binaric: hello_loop prints hello/world n times"),
    )
    .expect("export .bnr bundle");

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/samples");
    std::fs::create_dir_all(&root).expect("create tools/samples");

    let bnr_path = root.join("hello_world.bnr");
    std::fs::write(&bnr_path, bytes).expect("write hello_world.bnr");

    let sexpr_path = root.join("hello_world.sexpr");
    std::fs::write(&sexpr_path, print_program(&committed.program))
        .expect("write hello_world.sexpr");

    let _ = std::fs::remove_dir_all(&store_dir);

    println!(
        "wrote {} ({} bytes, root={:?}, hash={})",
        bnr_path.display(),
        bundle.raw_bytes_len,
        bundle.roots[0].name,
        bundle.roots[0].hash.to_hex(),
    );
    println!("wrote {}", sexpr_path.display());
}
