// On MSVC, libFuzzer's `main` must be forced into each fuzz binary. cargo-fuzz
// does that for every crate through RUSTFLAGS, which also reaches aethel-core's
// `cdylib` and fails its link ("unresolved external symbol main"). So run
// cargo-fuzz with `--no-include-main-msvc` and let the binaries ask for it here,
// where `rustc-link-arg-bins` keeps it off library targets.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/include:main");
    }
}
