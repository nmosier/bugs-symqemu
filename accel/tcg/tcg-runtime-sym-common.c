#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/helper-proto.h"
#include "exec/cpu_ldst.h"
#include "qemu/qemu-print.h"
#include "tcg/tcg.h"
#include "exec/translation-block.h"

#include "accel/tcg/tcg-runtime-sym-common.h"

/* Include the symbolic backend, using void* as expression type. */

#define SymExpr void*
#include "RuntimeCommon.h"

static SymExpr _sym_build_tsteq(SymExpr a, SymExpr b) {
    size_t bits_a = _sym_bits_helper(a);
    size_t bits_b = _sym_bits_helper(a);

    assert(bits_a == bits_b);

    return _sym_build_equal(_sym_build_and(a, b), _sym_build_integer(0, bits_a));
}

static SymExpr _sym_build_tstne(SymExpr a, SymExpr b) {
    size_t bits_a = _sym_bits_helper(a);
    size_t bits_b = _sym_bits_helper(a);

    assert(bits_a == bits_b);

    return _sym_build_not_equal(_sym_build_and(a, b), _sym_build_integer(0, bits_a));
}

/*
 * Compute is_taken from the concrete operand values directly. The helper's
 * is_taken arg comes through TCG plumbing that we've found unreliable
 * (cmov destination temp values get propagated wrong, TCG optimizer can
 * reorder around cond_result_temp lifetime, etc). By recomputing from
 * c1/c2/cond at helper time, we make the path-constraint direction
 * independent of any TCG-arg-passing issue.
 */
static int compute_is_taken(uint64_t c1, uint64_t c2, uint32_t cond, uint8_t result_bits)
{
    /* Mask to bit-width to match what TCG's setcond would have done. */
    uint64_t mask = (result_bits >= 64) ? ~(uint64_t)0 : (((uint64_t)1 << result_bits) - 1);
    uint64_t uc1 = c1 & mask, uc2 = c2 & mask;
    /* Sign-extend for signed comparisons. */
    int64_t sc1, sc2;
    if (result_bits >= 64) {
        sc1 = (int64_t)uc1; sc2 = (int64_t)uc2;
    } else {
        uint64_t sign_bit = (uint64_t)1 << (result_bits - 1);
        sc1 = (uc1 & sign_bit) ? (int64_t)(uc1 | ~mask) : (int64_t)uc1;
        sc2 = (uc2 & sign_bit) ? (int64_t)(uc2 | ~mask) : (int64_t)uc2;
    }
    switch (cond) {
        case TCG_COND_EQ:    return uc1 == uc2;
        case TCG_COND_NE:    return uc1 != uc2;
        case TCG_COND_TSTEQ: return (uc1 & uc2) == 0;
        case TCG_COND_TSTNE: return (uc1 & uc2) != 0;
        case TCG_COND_LT:    return sc1 <  sc2;
        case TCG_COND_LE:    return sc1 <= sc2;
        case TCG_COND_GT:    return sc1 >  sc2;
        case TCG_COND_GE:    return sc1 >= sc2;
        case TCG_COND_LTU:   return uc1 <  uc2;
        case TCG_COND_LEU:   return uc1 <= uc2;
        case TCG_COND_GTU:   return uc1 >  uc2;
        case TCG_COND_GEU:   return uc1 >= uc2;
        default:
            fprintf(stderr, "Unknown comparison operator 0x%x in compute_is_taken\n", cond);
            g_assert_not_reached();
    }
}

void *build_and_push_path_constraint_with_concrete(CPUArchState *env,
                                                    uint64_t c1, void *arg1_expr,
                                                    uint64_t c2, void *arg2_expr,
                                                    uint32_t comparison_operator,
                                                    uint8_t result_bits)
{
    int is_taken = compute_is_taken(c1, c2, comparison_operator, result_bits);
    return build_and_push_path_constraint(env, arg1_expr, arg2_expr,
                                          comparison_operator, (uint8_t)is_taken);
}

void *build_and_push_path_constraint(CPUArchState *env, void *arg1_expr, void *arg2_expr, uint32_t comparison_operator, uint8_t is_taken){
    void *(*handler)(void *, void*);
    switch (comparison_operator) {
        case TCG_COND_EQ:
            handler = _sym_build_equal;
            break;
        case TCG_COND_NE:
            handler = _sym_build_not_equal;
            break;

        case TCG_COND_TSTEQ:
            handler = _sym_build_tsteq;
            break;
        case TCG_COND_TSTNE:
            handler = _sym_build_tstne;
            break;

        case TCG_COND_LT:
            handler = _sym_build_signed_less_than;
            break;
        case TCG_COND_GE:
            handler = _sym_build_signed_greater_equal;
            break;
        case TCG_COND_GT:
            handler = _sym_build_signed_greater_than;
            break;
        case TCG_COND_LE:
            handler = _sym_build_signed_less_equal;
            break;

        case TCG_COND_LTU:
            handler = _sym_build_unsigned_less_than;
            break;
        case TCG_COND_GEU:
            handler = _sym_build_unsigned_greater_equal;
            break;
        case TCG_COND_GTU:
            handler = _sym_build_unsigned_greater_than;
            break;
        case TCG_COND_LEU:
            handler = _sym_build_unsigned_less_equal;
            break;

        default:
            fprintf(stderr, "Unknown comparison operator 0x%x\n", comparison_operator);
            g_assert_not_reached();
    }

    void *condition_symbol = handler(arg1_expr, arg2_expr);
    _sym_push_path_constraint(condition_symbol, is_taken, sym_constraint_pc(env));

    return condition_symbol;
}

/* Architecture-independent way to get the program counter */
target_ulong get_pc(CPUArchState *env)
{
    vaddr pc;
    uint64_t cs_base;
    uint32_t flags;

    cpu_get_tb_cpu_state(env, &pc, &cs_base, &flags);

    return pc;
}

/*
 * SymQEMU: PC to attach to a path constraint. Prefer the per-instruction
 * stamp from gen_helper_sym_set_pc when set (precise to the JCC/load that
 * generated the constraint); fall back to env->eip via get_pc() when the
 * stamp hasn't been emitted (which is only the case if SYMCC_VERIFY_PATH_SAT
 * is unset, where the constraint PC is metadata only).
 *
 * env->eip on x86 is updated lazily at TB boundaries, so get_pc(env)
 * returns the TB-entry PC for the entire TB — useless for diagnosing
 * which specific instruction inside the TB produced a bad constraint.
 */
target_ulong sym_constraint_pc(CPUArchState *env)
{
    uint64_t stamp = _sym_get_current_pc();
    if (stamp != 0) {
        return (target_ulong)stamp;
    }
    return get_pc(env);
}

void *sym_rotate_left(void *arg1_expr, void *arg2_expr) {
    /* The implementation follows the alternative implementation of
     * tcg_gen_rotl_i64 in tcg-op.c (which handles architectures that don't
     * support rotl directly). */

    uint8_t bits = _sym_bits_helper(arg1_expr);
    return _sym_build_or(
            _sym_build_shift_left(arg1_expr, arg2_expr),
            _sym_build_logical_shift_right(
                    arg1_expr,
                    _sym_build_sub(_sym_build_integer(bits, bits), arg2_expr)));
}

void *sym_rotate_right(void *arg1_expr, void *arg2_expr) {

    /* The implementation follows the alternative implementation of
     * tcg_gen_rotr_i64 in tcg-op.c (which handles architectures that don't
     * support rotr directly). */

    uint8_t bits = _sym_bits_helper(arg1_expr);
    return _sym_build_or(
            _sym_build_logical_shift_right(arg1_expr, arg2_expr),
            _sym_build_shift_left(
                    arg1_expr,
                    _sym_build_sub(_sym_build_integer(bits, bits), arg2_expr)));
}
