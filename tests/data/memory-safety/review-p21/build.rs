fn main() {
    let dir = std::env::var("SHIM_DIR").unwrap();
    println!("cargo:rustc-link-search=native={}", dir);
    println!("cargo:rustc-link-lib=static=marker_shim");
    println!("cargo:rerun-if-env-changed=SHIM_DIR");
}
