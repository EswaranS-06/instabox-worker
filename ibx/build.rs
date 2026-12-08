fn main() {
    println!("cargo:rerun-if-env-changed=IBX_BUILD_VERSION");
    if let Ok(v) = std::env::var("IBX_BUILD_VERSION") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            println!("cargo:rustc-env=IBX_EFFECTIVE_VERSION={trimmed}");
            return;
        }
    }
    println!(
        "cargo:rustc-env=IBX_EFFECTIVE_VERSION={}",
        env!("CARGO_PKG_VERSION")
    );
}
