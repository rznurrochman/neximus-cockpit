//! Embeds the webmail SPA (`webmail/build` at the repository root). When it has not been built yet (fresh checkout,
//! backend-only work) a placeholder page is embedded instead so the crate always compiles.
use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let spa = manifest.join("../../../webmail/build");
    println!("cargo:rerun-if-changed=build.rs");
    let dir = if spa.join("index.html").is_file() {
        println!("cargo:rerun-if-changed={}", spa.display());
        spa.canonicalize().unwrap_or(spa)
    } else {
        let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("spa-placeholder");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(
            out.join("index.html"),
            "<!doctype html><meta charset=utf-8><title>Webmail</title><p>The webmail interface has not been built.</p>",
        )
        .unwrap();
        out
    };
    println!("cargo:rustc-env=WEBMAIL_SPA_DIR={}", dir.display());
}
