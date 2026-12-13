/* Valgrind client requests, wrapped as ordinary C functions so that Rust can call them.
 *
 * The technique and this file's shape follow the ct-check harness of kopis-rs (see
 * vendor/kopis/ct-check/shim.c): secret bytes are tagged *undefined*, and Memcheck then reports
 * every conditional branch and every memory address that depends on them.
 *
 * When the Valgrind headers are not installed, build.rs defines XIPHOS_CT_NO_VALGRIND and the
 * functions do nothing, so that the rest of the workspace still builds and tests. A harness
 * built that way says so and refuses to report a result. */

#include <stddef.h>

#ifndef XIPHOS_CT_NO_VALGRIND
#include <valgrind/memcheck.h>

void xiphos_ct_make_undefined(void *p, size_t n) { (void)VALGRIND_MAKE_MEM_UNDEFINED(p, n); }
void xiphos_ct_make_defined(void *p, size_t n) { (void)VALGRIND_MAKE_MEM_DEFINED(p, n); }
int xiphos_ct_running_on_valgrind(void) { return RUNNING_ON_VALGRIND != 0; }
/* Errors that occur while reporting is disabled are neither printed nor counted, but the
 * definedness tags keep propagating. Used to set up tainted keys without their import showing
 * up in the report of the operation under test. */
void xiphos_ct_disable_reporting(void) { VALGRIND_DISABLE_ERROR_REPORTING; }
void xiphos_ct_enable_reporting(void) { VALGRIND_ENABLE_ERROR_REPORTING; }
int xiphos_ct_has_valgrind_headers(void) { return 1; }

#else

void xiphos_ct_make_undefined(void *p, size_t n) { (void)p; (void)n; }
void xiphos_ct_make_defined(void *p, size_t n) { (void)p; (void)n; }
int xiphos_ct_running_on_valgrind(void) { return 0; }
void xiphos_ct_disable_reporting(void) {}
void xiphos_ct_enable_reporting(void) {}
int xiphos_ct_has_valgrind_headers(void) { return 0; }

#endif
