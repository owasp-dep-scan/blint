// Built with:
//   rustc --crate-type cdylib -C opt-level=0 -C panic=abort \
//     -C strip=debuginfo -C link-arg=-Wl,-dead_strip \
//     --target aarch64-apple-darwin -o libcrossing.dylib crossing.rs
// (rustc 1.100.1). `copy_name` is a Rust function, v0 mangled as
// __RNvCsljjZJaErnUg_8crossing9copy_name in the Mach-O symbol table, whose
// `bl` at 0x4d0 calls the C library's strcpy through its stub.
use std::os::raw::c_char;

extern "C" {
    fn strcpy(dst: *mut c_char, src: *const c_char) -> *mut c_char;
}

#[inline(never)]
pub fn copy_name(dst: &mut [c_char; 8], src: *const c_char) {
    unsafe {
        strcpy(dst.as_mut_ptr(), src);
    }
}

#[no_mangle]
pub extern "C" fn crossing_entry(src: *const c_char) -> c_char {
    let mut buf = [0 as c_char; 8];
    copy_name(&mut buf, src);
    buf[0]
}
