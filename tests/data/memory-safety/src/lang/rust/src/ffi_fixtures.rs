//! Memory-safety defects that Rust code can still have: calls into C through
//! `unsafe` and raw-pointer writes that skip the bounds check. At the binary
//! level they look the same as their C counterparts, so the same detectors
//! must find them, while the safe twins carry Rust's own bounds checks.
use std::ffi::c_char;
use std::hint::black_box;
use std::ptr::addr_of_mut;

extern "C" {
    fn strcpy(dst: *mut c_char, src: *const c_char) -> *mut c_char;
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
}

static mut TABLE: [u32; 32] = [0; 32];

#[no_mangle]
pub unsafe extern "C" fn bad_ffi_strcpy(input: *const c_char) -> u8 {
    let mut buf = [0 as c_char; 16];
    strcpy(buf.as_mut_ptr(), input); // @expect cwe=120 kind=unbounded-copy sink=strcpy
    black_box(&buf);
    buf[0] as u8
}

#[no_mangle]
pub unsafe extern "C" fn bad_ffi_memcpy_const(input: *const u8) -> u8 {
    let mut buf = [0u8; 16];
    memcpy(buf.as_mut_ptr(), input, 256); // @expect cwe=121 kind=stack-buffer-overflow sink=memcpy needs=frame-layout
    black_box(&buf);
    buf[0]
}

#[no_mangle]
pub unsafe extern "C" fn good_ffi_memcpy_exact(input: *const u8) -> u8 {
    let mut buf = [0u8; 16];
    memcpy(buf.as_mut_ptr(), input, buf.len()); // @nofinding
    black_box(&buf);
    buf[0]
}

#[no_mangle]
pub unsafe extern "C" fn bad_unchecked_index(idx: usize, v: u32) {
    let table = addr_of_mut!(TABLE) as *mut u32;
    *table.add(idx) = v; // @expect cwe=129 kind=unchecked-index sink=array-store
}

#[no_mangle]
pub unsafe extern "C" fn good_checked_index(idx: usize, v: u32) -> bool {
    let table = &mut *addr_of_mut!(TABLE);
    match table.get_mut(idx) {
        Some(slot) => {
            *slot = v; // @nofinding
            true
        }
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn good_safe_index(idx: usize) -> u32 {
    let local = black_box([1u32; 8]);
    local[idx] // @nofinding
}
