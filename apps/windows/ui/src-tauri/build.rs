#[path = "../../app-core/src/icon.rs"]
mod icon;

fn main() {
    // `generate_context!` and the Windows resource read `icons/icon.png` and
    // `icons/icon.ico`; the installer packs the same `.ico`. They are drawn
    // here and gitignored, so the repository carries no image files.
    std::fs::create_dir_all("icons").expect("create icons/");
    std::fs::write("icons/icon.png", icon::png(32)).expect("write icon.png");
    std::fs::write("icons/icon.ico", icon::ico(&[16, 24, 32, 48, 256])).expect("write icon.ico");
    println!("cargo:rerun-if-changed=../../app-core/src/icon.rs");
    tauri_build::build();
}
