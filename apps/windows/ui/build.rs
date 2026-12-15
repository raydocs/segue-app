#[path = "../app-core/src/icon.rs"]
#[allow(dead_code)]
mod icon;

fn main() {
    // The installer packs `icons/icon.ico`, and Windows shows the one
    // embedded in Segue.exe. It is drawn in code and gitignored, so the
    // repository carries no image files.
    std::fs::create_dir_all("icons").expect("create icons/");
    let ico = icon::ico(&[16, 24, 32, 48, 256], |raw| {
        miniz_oxide::deflate::compress_to_vec_zlib(raw, 10)
    });
    std::fs::write("icons/icon.ico", ico).expect("write icon.ico");
    println!("cargo:rerun-if-changed=../app-core/src/icon.rs");
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("icons/icon.ico")
            .set("ProductName", "Segue")
            .set("FileDescription", "Segue");
        res.compile().expect("embed the Windows resource");
    }
}
