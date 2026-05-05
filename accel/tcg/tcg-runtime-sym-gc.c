/*
 * SymQEMU: deferred symbolic-runtime garbage collection.
 *
 * tcg-runtime-sym.c emits gen_helper_sym_collect_garbage() at TB ends, but
 * dereferencing entries in the SymCC expression registry while another guest
 * CPU is mid-TB on another host thread is unsafe (those threads may hold raw
 * SymExpr* in TCG-helper C locals that the GC reachability set does not
 * cover). We therefore queue the actual sweep as an async_safe work item;
 * QEMU's cpu_loop drains the work queue with start_exclusive() in effect, so
 * the sweep runs with every guest CPU paused at a TB boundary and every live
 * SymExpr* reachable through env_exprs or the registered shadow pages.
 *
 * This logic lives in its own translation unit so tcg-runtime-sym.c.o does
 * not reference async_safe_run_on_cpu / current_cpu directly. That keeps the
 * symbol closure of the unit test (tests/unit/check-sym-runtime) narrow:
 * those symbols would otherwise cascade cpu-common.c.o → main.c.o (via
 * qemu_cpu_kick) → multiple-definition and undefined-reference errors.
 */

#include "qemu/osdep.h"
#include "qemu/atomic.h"
#include "hw/core/cpu.h"

#define SymExpr void*
#include "RuntimeCommon.h"

extern void (*sym_gc_request_hook)(void);

static int sym_gc_pending;

static void sym_gc_safepoint(CPUState *cpu, run_on_cpu_data data)
{
    (void)cpu;
    (void)data;
    _sym_collect_garbage_now();
    qatomic_set(&sym_gc_pending, 0);
}

static void sym_gc_request(void)
{
    if (qatomic_xchg(&sym_gc_pending, 1) != 0) {
        /* A safepoint sweep is already queued or in flight. */
        return;
    }
    async_safe_run_on_cpu(current_cpu, sym_gc_safepoint, RUN_ON_CPU_NULL);
}

void sym_gc_init(void);
void sym_gc_init(void)
{
    sym_gc_request_hook = sym_gc_request;
}
