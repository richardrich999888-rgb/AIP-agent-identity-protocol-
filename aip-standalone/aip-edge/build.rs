fn main() {
    // Cargo supplies the build mode even when tests and final binaries live in different trees.
    let profile = std::env::var("PROFILE").expect("Cargo sets PROFILE for build scripts");
    println!("cargo:rustc-env=AIP_EDGE_BUILD_PROFILE={profile}");
    println!("cargo:rerun-if-changed=build.rs");
}
