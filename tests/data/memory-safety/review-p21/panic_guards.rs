//! Raw stores in Rust next to the language's own checks. Only a bounds
//! check on the stored index, on every path to the store, covers it.
//! Each case is built twice: with the Rust ABI, whose panic calls may
//! unwind, and with the C ABI, whose panic calls end in a trap.
use std::hint::black_box;
use std::ptr::{addr_of, addr_of_mut};

static mut TABLE: [u32; 32] = [0; 32];
static mut OTHER: [u32; 8] = [0; 8];

macro_rules! cases {
    ($($abi:tt)*) => {
        /// A bounds check on `i` against OTHER dominates a raw store at `j`.
        #[inline(never)]
        pub unsafe $($abi)* fn wrong_index_check(i: usize, j: usize, v: u32) -> u32 {
            let o = black_box(&*addr_of!(OTHER));
            let x = o[i];
            let t = addr_of_mut!(TABLE) as *mut u32;
            *t.add(j) = v.wrapping_add(x); // unchecked store
            x
        }

        /// The bounds check runs on one branch only; the store runs on both.
        #[inline(never)]
        pub unsafe $($abi)* fn check_on_other_path(flag: u32, i: usize, j: usize, v: u32) -> u32 {
            let o = black_box(&*addr_of!(OTHER));
            let mut x = 0;
            if black_box(flag) != 0 {
                x = o[i];
            }
            let t = addr_of_mut!(TABLE) as *mut u32;
            *t.add(j) = v.wrapping_add(x); // unchecked store
            x
        }

        /// The add-overflow check of `j + 1` dominates the store; it bounds nothing.
        #[inline(never)]
        pub unsafe $($abi)* fn overflow_check_only(j: usize, v: u32) {
            let t = addr_of_mut!(TABLE) as *mut u32;
            let k = j + 1;
            *t.add(k) = v; // unchecked store
        }

        /// No check at all.
        #[inline(never)]
        pub unsafe $($abi)* fn no_check(j: usize, v: u32) {
            let t = addr_of_mut!(TABLE) as *mut u32;
            *t.add(j) = v; // unchecked store
        }

        /// Safe indexing: the bounds check covers the store's own index.
        #[inline(never)]
        pub unsafe $($abi)* fn real_check(j: usize, v: u32) {
            let t = &mut *addr_of_mut!(TABLE);
            t[j] = v; // checked store
        }

        pub unsafe fn run(flag: u32, i: usize, j: usize, v: u32) -> u32 {
            let mut r = wrong_index_check(i, j, v);
            r = r.wrapping_add(check_on_other_path(flag, i, j, v));
            overflow_check_only(j, v);
            no_check(j, v);
            real_check(j, v);
            r
        }
    };
}

pub mod rust_abi {
    use super::*;
    cases!();
}

pub mod c_abi {
    use super::*;
    cases!(extern "C");
}

#[no_mangle]
pub unsafe extern "C" fn panic_guards_entry(flag: u32, i: usize, j: usize, v: u32) -> u32 {
    rust_abi::run(flag, i, j, v).wrapping_add(c_abi::run(flag, i, j, v))
}

extern "C" {
    fn rust_shim_local() -> *mut std::ffi::c_char;
}

#[no_mangle]
pub unsafe extern "C" fn marker_shim_entry() -> usize {
    black_box(rust_shim_local()) as usize
}
