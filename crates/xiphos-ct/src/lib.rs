//! Secret-tagging primitives for the constant-time harness.
//!
//! The technique is the one the `ct-check` harness of `kopis-rs` uses (and BoringSSL before
//! it, where it is called *ctgrind*): tag every secret byte as **undefined** memory and run
//! the code under Valgrind's Memcheck. Memcheck reports "conditional jump or move depends on
//! uninitialised value(s)" and "use of uninitialised value" for an address, which are exactly
//! a secret-dependent branch and a secret-dependent memory access. Definedness propagates
//! through arithmetic bit by bit, so masking, rotation and constant-time selection stay
//! silent however much secret data flows through them.
//!
//! What a report does and does not show:
//!
//! * It covers the instructions that actually ran, on the inputs that were actually used. A
//!   leak on a path this run did not take is not reported.
//! * It works on machine code, so it covers hand-written SIMD and whatever the optimiser
//!   produced, for this compiler, these flags and this CPU feature set only.
//! * It says *that* a branch or an address depends on a secret, not whether that is
//!   exploitable.

use core::ffi::c_void;

unsafe extern "C" {
    fn xiphos_ct_make_undefined(p: *mut c_void, n: usize);
    fn xiphos_ct_make_defined(p: *mut c_void, n: usize);
    fn xiphos_ct_running_on_valgrind() -> i32;
    fn xiphos_ct_disable_reporting();
    fn xiphos_ct_enable_reporting();
    fn xiphos_ct_has_valgrind_headers() -> i32;
}

/// Whether the harness was compiled against Valgrind's headers. If not, nothing here does
/// anything.
pub fn built_with_valgrind() -> bool {
    // SAFETY: a C function without arguments or side effects.
    unsafe { xiphos_ct_has_valgrind_headers() != 0 }
}

/// Whether this process is running under Valgrind.
pub fn under_valgrind() -> bool {
    // SAFETY: a Valgrind client request without arguments; a no-op outside Valgrind.
    unsafe { xiphos_ct_running_on_valgrind() != 0 }
}

/// Marks the bytes of `v` secret. From here on, a branch taken on them or an address computed
/// from them is an error.
///
/// The `&mut` matters: tagging is invisible to the optimiser, so with a shared reference it
/// could keep assuming it knows the contents and fold away the very loads and branches under
/// observation. (The same remark is made, at more length, in the upstream harness.)
pub fn classify<T: ?Sized>(v: &mut T) {
    let len = core::mem::size_of_val(v);
    // SAFETY: `v` is a valid, exclusively borrowed object of `len` bytes; the request only
    // changes Valgrind's shadow state.
    unsafe { xiphos_ct_make_undefined(v as *mut T as *mut c_void, len) }
}

/// Marks the bytes of `v` public again.
pub fn declassify<T: ?Sized>(v: &T) {
    let len = core::mem::size_of_val(v);
    // SAFETY: `v` is a valid object of `len` bytes; the request only changes Valgrind's
    // shadow state and does not write to the object.
    unsafe { xiphos_ct_make_defined(v as *const T as *mut c_void, len) }
}

/// Runs `f` with error reporting switched off. Tags keep propagating; errors are neither
/// printed nor counted. For setting up tainted state whose construction is not the operation
/// under test.
pub fn unreported<R>(f: impl FnOnce() -> R) -> R {
    // SAFETY: client requests without arguments, balanced below.
    unsafe { xiphos_ct_disable_reporting() };
    let out = f();
    // SAFETY: as above.
    unsafe { xiphos_ct_enable_reporting() };
    out
}
