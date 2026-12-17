#![no_std]
use core::ffi::c_char;

unsafe extern "C" {
    fn strlen(s: *const c_char) -> usize;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }

#[inline(never)]
fn add_it(a: u32, b: u32) -> u32 { a + b }

#[inline(never)]
fn index_it(v: &[u8], i: usize) -> u8 { v[i] }

#[unsafe(no_mangle)]
pub extern "C" fn rlib_entry(s: *const c_char, n: u32, v: *const u8, len: usize, i: usize) -> u32 {
    let l = unsafe { strlen(s) } as u32;
    let slice = unsafe { core::slice::from_raw_parts(v, len) };
    add_it(l, n) + index_it(slice, i) as u32
}
