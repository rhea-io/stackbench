//! What Cargo builds the shim as, for the status file's "build": the
//! profile, its optimization level, whether it has debug info and, when the
//! environment sets it (Nix does), the debug-info level of the profile.

fn main() {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|e| panic!("{name}: {e}"));
    let profile = var("PROFILE");
    let level = format!(
        "CARGO_PROFILE_{}_DEBUG",
        if profile == "debug" { "DEV" } else { "RELEASE" }
    );
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed={level}");
    println!("cargo:rustc-env=NTCP_MUX_PROFILE={profile}");
    println!("cargo:rustc-env=NTCP_MUX_OPT_LEVEL={}", var("OPT_LEVEL"));
    println!("cargo:rustc-env=NTCP_MUX_DEBUG={}", var("DEBUG"));
    println!(
        "cargo:rustc-env=NTCP_MUX_DEBUG_LEVEL={}",
        std::env::var(&level).unwrap_or_default()
    );
}
