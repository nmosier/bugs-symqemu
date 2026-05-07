/*
 * This file is part of SymQEMU.
 *
 * SymQEMU is free software: you can redistribute it and/or modify it under the
 * terms of the GNU General Public License as published by the Free Software
 * Foundation, either version 2 of the License, or (at your option) any later
 * version.
 *
 * SymQEMU is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
 * A PARTICULAR PURPOSE. See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * SymQEMU. If not, see <https://www.gnu.org/licenses/>.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/helper-proto.h"
#include "exec/cpu_ldst.h"
#include "qemu/qemu-print.h"
#include "tcg/tcg.h"
#include "exec/translation-block.h"
#include "accel/tcg/tcg-runtime-sym-common.h"

#define HELPER_H  "accel/tcg/tcg-runtime-sym.h"
#include "exec/helper-info.c.inc"
#undef  HELPER_H

/* Include the symbolic backend, using void* as expression type. */

#define SymExpr void*
#include "RuntimeCommon.h"

/* Returning NULL for unimplemented functions is equivalent to concretizing and
 * allows us to run without all symbolic handlers fully implemented. */

#define NOT_IMPLEMENTED NULL

/* A slightly questionable macro to help with the repetitive parts of
 * implementing the symbolic handlers: assuming the existence of concrete
 * arguments "arg1" and "arg2" along with variables "arg1_expr" and "arg2_expr"
 * for the corresponding expressions, it expands into code that returns early if
 * both expressions are NULL and otherwise creates the missing expression.*/

#define BINARY_HELPER_ENSURE_EXPRESSIONS                                       \
    if (arg1_expr == NULL && arg2_expr == NULL) {                              \
        return NULL;                                                           \
    }                                                                          \
                                                                               \
    /* SymQEMU diagnostic: validate non-NULL operand shadows against the       \
     * concrete operand values BEFORE substituting NULLs with concrete         \
     * constants. Catches register-side stale shadow at the first binop. */    \
    if (arg1_expr != NULL)                                                     \
        _sym_check_operand_consistency(arg1, arg1_expr,                        \
                                       _sym_get_current_pc(), "binop arg1"); \
    if (arg2_expr != NULL)                                                     \
        _sym_check_operand_consistency(arg2, arg2_expr,                        \
                                       _sym_get_current_pc(), "binop arg2"); \
                                                                               \
    if (arg1_expr == NULL) {                                                   \
        arg1_expr = _sym_build_integer(arg1, _sym_bits_helper(arg2_expr));     \
    }                                                                          \
                                                                               \
    if (arg2_expr == NULL) {                                                   \
        arg2_expr = _sym_build_integer(arg2, _sym_bits_helper(arg1_expr));     \
    }                                                                          \
                                                                               \
    assert(_sym_bits_helper(arg1_expr) == 32 ||                                \
           _sym_bits_helper(arg1_expr) == 64);                                 \
    assert(_sym_bits_helper(arg2_expr) == 32 ||                                \
           _sym_bits_helper(arg2_expr) == 64);                                 \
    assert(_sym_bits_helper(arg1_expr) == _sym_bits_helper(arg2_expr));

/* This macro declares a binary helper function with 64-bit arguments and
 * defines a 32-bit helper function that delegates to it. Use it instead of the
 * function prototype in helper definitions. */

#define DECL_HELPER_BINARY(name)                                               \
    void *HELPER(sym_##name##_i32)(uint32_t arg1, void *arg1_expr,             \
                                   uint32_t arg2, void *arg2_expr) {           \
        return HELPER(sym_##name##_i64)(arg1, arg1_expr, arg2, arg2_expr);     \
    }                                                                          \
                                                                               \
    void *HELPER(sym_##name##_i64)(uint64_t arg1, void *arg1_expr,             \
                                   uint64_t arg2, void *arg2_expr)

/* To save implementation effort, the macro below defines handlers following the
 * standard scheme of binary operations:
 *
 * 1. Return NULL if both operands are concrete.
 * 2. Create any missing expression.
 * 3. Create an expression representing the operation.
 *
 * For example, DEF_HELPER_BINARY(divu, unsigned_div) defines helpers
 * "helper_sym_divu_i32/i64" backed by the run-time function
 * "_sym_build_unsigned_div". The 32-bit helper just extends the arguments and
 * calls the 64-bit helper. */

#define DEF_HELPER_BINARY(qemu_name, symcc_name)                               \
    DECL_HELPER_BINARY(qemu_name) {                                            \
        BINARY_HELPER_ENSURE_EXPRESSIONS;                                      \
        return _sym_build_##symcc_name(arg1_expr, arg2_expr);                  \
    }


/* The binary helpers */

DEF_HELPER_BINARY(add, add)
DEF_HELPER_BINARY(sub, sub)
DEF_HELPER_BINARY(mul, mul)
DEF_HELPER_BINARY(div, signed_div)
DEF_HELPER_BINARY(divu, unsigned_div)
DEF_HELPER_BINARY(rem, signed_rem)
DEF_HELPER_BINARY(remu, unsigned_rem)
DEF_HELPER_BINARY(and, and)
DEF_HELPER_BINARY(or, or)
DEF_HELPER_BINARY(xor, xor)
DEF_HELPER_BINARY(shift_right, logical_shift_right)
DEF_HELPER_BINARY(arithmetic_shift_right, arithmetic_shift_right)
DEF_HELPER_BINARY(shift_left, shift_left)

void *HELPER(sym_neg)(void *expr)
{
    if (expr == NULL)
        return NULL;

    return _sym_build_neg(expr);
}

DECL_HELPER_BINARY(andc)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;
    return _sym_build_and(arg1_expr, _sym_build_not(arg2_expr));
}

DECL_HELPER_BINARY(eqv)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;
    return _sym_build_not(_sym_build_xor(arg1_expr, arg2_expr));
}

DECL_HELPER_BINARY(nand)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;
    return _sym_build_not(_sym_build_and(arg1_expr, arg2_expr));
}

DECL_HELPER_BINARY(nor)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;
    return _sym_build_not(_sym_build_or(arg1_expr, arg2_expr));
}

DECL_HELPER_BINARY(orc)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;
    return _sym_build_or(arg1_expr, _sym_build_not(arg2_expr));
}

void *HELPER(sym_not)(void *expr)
{
    if (expr == NULL)
        return NULL;

    return _sym_build_not(expr);
}

void *HELPER(sym_muluh_i64)(uint64_t arg1, void *arg1_expr,
                            uint64_t arg2, void *arg2_expr)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;

    assert(_sym_bits_helper(arg1_expr) == 64 &&
           _sym_bits_helper(arg2_expr) == 64);
    void *full_result = _sym_build_mul(_sym_build_zext(arg1_expr, 64),
                                       _sym_build_zext(arg2_expr, 64));
    return _sym_extract_helper(full_result, 127, 64);
}

void *HELPER(sym_sext)(void *expr, uint64_t target_length)
{
    if (expr == NULL)
        return NULL;

    size_t current_bits = _sym_bits_helper(expr);
    size_t bits_to_keep = target_length * 8;
    void *shift_distance_expr = _sym_build_integer(
        current_bits - bits_to_keep, current_bits);

    return _sym_build_arithmetic_shift_right(
        _sym_build_shift_left(expr, shift_distance_expr),
        shift_distance_expr);
}

void *HELPER(sym_zext)(void *expr, uint64_t target_length)
{
    if (expr == NULL)
        return NULL;

    size_t current_bits = _sym_bits_helper(expr);
    size_t desired_bits = target_length * 8;

    return _sym_build_and(
        expr,
        _sym_build_integer((1ull << desired_bits) - 1, current_bits));
}

void *HELPER(sym_sext_i32_i64)(void *expr)
{
    if (expr == NULL)
        return NULL;

    assert(_sym_bits_helper(expr) == 32);
    return _sym_build_sext(expr, 32); /* extend by 32 */
}

void *HELPER(sym_zext_i32_i64)(void *expr)
{
    if (expr == NULL)
        return NULL;

    assert(_sym_bits_helper(expr) == 32);
    return _sym_build_zext(expr, 32); /* extend by 32 */
}

void *HELPER(sym_trunc_i64_i32)(void *expr)
{
    if (expr == NULL)
        return NULL;

    assert(_sym_bits_helper(expr) == 64);
    return _sym_build_trunc(expr, 32);
}

void *HELPER(sym_bswap)(void *expr, uint64_t length)
{
    if (expr == NULL)
        return NULL;

    /* The implementation follows the alternative implementations of
     * tcg_gen_bswap* in tcg-op.c (which handle architectures that don't support
     * bswap directly). */

    size_t bits = _sym_bits_helper(expr);
    void *eight = _sym_build_integer(8, bits);
    void *sixteen = _sym_build_integer(16, bits);
    void *thirty_two = _sym_build_integer(32, bits);
    void *forty_eight = _sym_build_integer(48, bits);

    switch (length) {
    case 2:
        return _sym_build_or(
            _sym_build_shift_left(HELPER(sym_zext)(expr, 1), eight),
            _sym_build_logical_shift_right(expr, eight));
    case 4: {
        void *mask = _sym_build_integer(0x00ff00ff, bits);

        /* This is equivalent to the temporary "ret" after the first block. */
        void *first_block = _sym_build_or(
            _sym_build_and(
                _sym_build_logical_shift_right(expr, eight),
                mask),
            _sym_build_shift_left(_sym_build_and(expr, mask), eight));

        /* This is the second block. */
        if (bits == 32)
            return _sym_build_or(
                _sym_build_logical_shift_right(first_block, sixteen),
                _sym_build_shift_left(first_block, sixteen));
        else
            return _sym_build_or(
                _sym_build_logical_shift_right(first_block, sixteen),
                _sym_build_logical_shift_right(
                    _sym_build_shift_left(first_block, forty_eight),
                    thirty_two));
    }
    case 8: {
        void *mask1 = _sym_build_integer(0x00ff00ff00ff00ffull, 64);
        void *mask2 = _sym_build_integer(0x0000ffff0000ffffull, 64);

        /* This is equivalent to the temporary "ret" after the first block. */
        void *first_block = _sym_build_or(
            _sym_build_and(_sym_build_logical_shift_right(expr, eight), mask1),
            _sym_build_shift_left(_sym_build_and(expr, mask1), eight));

        /* Here we replicate the second block. */
        void *second_block = _sym_build_or(
            _sym_build_and(
                _sym_build_logical_shift_right(first_block, sixteen),
                mask2),
            _sym_build_shift_left(_sym_build_and(first_block, mask2), sixteen));

        /* And finally the third block. */
        return _sym_build_or(
            _sym_build_logical_shift_right(second_block, thirty_two),
            _sym_build_shift_left(second_block, thirty_two));
    }
    default:
        g_assert_not_reached();
    }
}

static void *sym_load_guest_internal(CPUArchState *env,
                                     target_ulong addr, void *addr_expr,
                                     uint64_t load_length, uint8_t result_length,
                                     target_ulong mmu_idx)
{
    /* Try an alternative address.
     * addr_expr's width is whatever the TCG instrumentation produced for the
     * address temp (e.g. 64 bits even on 32-bit guests, because preserve_addr
     * zero-extends i32 addresses to i64). Match the constant to that width. */
    if (addr_expr != NULL)
        _sym_push_path_constraint(
            _sym_build_equal(
                addr_expr,
                _sym_build_integer(addr, _sym_bits_helper(addr_expr))),
            true, sym_constraint_pc(env));

    void *host_addr = tlb_vaddr_to_host(env, addr, MMU_DATA_LOAD, mmu_idx);
    void *memory_expr = _sym_read_memory((uint8_t*)host_addr, load_length, true);

    /* Diagnostic: catch stale shadow at the load site. */
    _sym_check_load_consistency((uint8_t*)host_addr, (size_t)load_length,
                                memory_expr, sym_constraint_pc(env));

    if (load_length == result_length || memory_expr == NULL)
        return memory_expr;
    else
        return _sym_build_zext(memory_expr, (result_length - load_length) * 8);
}

void *HELPER(sym_load_guest_i32)(CPUArchState *env,
                                 uint64_t addr, void *addr_expr,
                                 uint64_t length, uint64_t mmu_idx)
{
    return sym_load_guest_internal(env, addr, addr_expr, length, 4, mmu_idx);
}

void *HELPER(sym_load_guest_i64)(CPUArchState *env,
                                 uint64_t addr, void *addr_expr,
                                 uint64_t length, uint64_t mmu_idx)
{
    return sym_load_guest_internal(env, addr, addr_expr, length, 8, mmu_idx);
}

static void sym_store_guest_internal(CPUArchState *env,
                                     uint64_t value, void *value_expr,
                                     uint64_t addr, void *addr_expr,
                                     uint64_t length, target_ulong mmu_idx)
{
    /* See sym_load_guest_internal — addr_expr can be wider than target_ulong. */
    if (addr_expr != NULL)
        _sym_push_path_constraint(
            _sym_build_equal(
                addr_expr,
                _sym_build_integer(addr, _sym_bits_helper(addr_expr))),
            true, sym_constraint_pc(env));

    /* Diagnostic: catch stale register shadow at the moment a store
     * propagates it to memory. Fires earlier than the consumer-side ops
     * check. */
    _sym_check_store_consistency(value, value_expr, (size_t)length,
                                 sym_constraint_pc(env));

    void *host_addr = tlb_vaddr_to_host(env, addr, MMU_DATA_STORE, mmu_idx);
    _sym_write_memory((uint8_t*)host_addr, length, value_expr, true);
}

void HELPER(sym_store_guest_i32)(CPUArchState *env,
                                 uint32_t value, void *value_expr,
                                 uint64_t addr, void *addr_expr,
                                 uint64_t length, uint64_t mmu_idx)
{
    return sym_store_guest_internal(
        env, value, value_expr, addr, addr_expr, length, mmu_idx);
}

void HELPER(sym_store_guest_i64)(CPUArchState *env,
                                 uint64_t value, void *value_expr,
                                 uint64_t addr, void *addr_expr,
                                 uint64_t length, uint64_t mmu_idx)
{
    return sym_store_guest_internal(
        env, value, value_expr, addr, addr_expr, length, mmu_idx);
}

static void *sym_load_host_internal(void *addr, uint64_t offset,
                                    uint64_t load_length, uint64_t result_length)
{
    void *memory_expr = _sym_read_memory(
        (uint8_t*)addr + offset, load_length, true);

    /* Diagnostic: catch stale shadow on host-side loads (FPU/SSE helpers,
     * env-state reads inside helper functions, etc). */
    _sym_check_load_consistency((uint8_t*)addr + offset, (size_t)load_length,
                                memory_expr, _sym_get_current_pc());

    if (load_length == result_length || memory_expr == NULL)
        return memory_expr;
    else
        return _sym_build_zext(memory_expr, (result_length - load_length) * 8);
}

void *HELPER(sym_load_host_i32)(void *addr, uint64_t offset, uint64_t length)
{
    return sym_load_host_internal(addr, offset, length, 4);
}

void *HELPER(sym_load_host_i64)(void *addr, uint64_t offset, uint64_t length)
{
    return sym_load_host_internal(addr, offset, length, 8);
}

void *HELPER(sym_load_host_vec)(void *addr, uint64_t offset, uint64_t length)
{
    return sym_load_host_internal(addr, offset, length, length);
}

void HELPER(sym_store_host)(void *value_expr, void *addr,
                                uint64_t offset, uint64_t length)
{
    _sym_write_memory((uint8_t*)addr + offset, length, value_expr, true);
}

DECL_HELPER_BINARY(rotate_left)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;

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

DECL_HELPER_BINARY(rotate_right)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;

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

void *HELPER(sym_extract_i32)(void *expr, uint32_t ofs, uint32_t len)
{
    return HELPER(sym_extract_i64)(expr, ofs, len);
}

void *HELPER(sym_extract_i64)(void *expr, uint64_t ofs, uint64_t len)
{
    if (expr == NULL)
        return NULL;

    return _sym_build_zext(
        _sym_extract_helper(expr, ofs + len - 1, ofs),
        _sym_bits_helper(expr) - len);
}

void *HELPER(sym_extract2_i32)(uint32_t ah, void *ah_expr,
                               uint32_t al, void *al_expr,
                               uint64_t ofs)
{
    if (ah_expr == NULL && al_expr == NULL)
        return NULL;

    if (ah_expr == NULL)
        ah_expr = _sym_build_integer(ah, 32);

    if (al_expr == NULL)
        al_expr = _sym_build_integer(al, 32);

    /* The implementation follows the alternative implementation of
     * tcg_gen_extract2_i32 in tcg-op.c (which handles architectures that don't
     * support extract2 directly). */

    if (ofs == 0)
        return al_expr;
    if (ofs == 32)
        return ah_expr;

    return HELPER(sym_deposit_i32)(
        al >> ofs,
        _sym_build_logical_shift_right(
            al_expr,
            _sym_build_integer(ofs, 32)),
        ah, ah_expr,
        32 - ofs,
        ofs);
}

void *HELPER(sym_extract2_i64)(uint64_t ah, void *ah_expr,
                               uint64_t al, void *al_expr,
                               uint64_t ofs)
{
    if (ah_expr == NULL && al_expr == NULL)
        return NULL;

    if (ah_expr == NULL)
        ah_expr = _sym_build_integer(ah, 64);

    if (al_expr == NULL)
        al_expr = _sym_build_integer(al, 64);

    /* The implementation follows the alternative implementation of
     * tcg_gen_extract2_i64 in tcg-op.c (which handles architectures that don't
     * support extract2 directly). */

    if (ofs == 0)
        return al_expr;
    if (ofs == 64)
        return ah_expr;

    return HELPER(sym_deposit_i64)(
        al >> ofs,
        _sym_build_logical_shift_right(
            al_expr,
            _sym_build_integer(ofs, 64)),
        ah, ah_expr,
        64 - ofs,
        ofs);
}

void *HELPER(sym_sextract_i32)(void *expr, uint32_t ofs, uint32_t len)
{
    return HELPER(sym_sextract_i64)(expr, ofs, len);
}

void *HELPER(sym_sextract_i64)(void *expr, uint64_t ofs, uint64_t len)
{
    if (expr == NULL)
        return NULL;

    return _sym_build_sext(
        _sym_extract_helper(expr, ofs + len - 1, ofs),
        _sym_bits_helper(expr) - len);
}

void *HELPER(sym_deposit_i32)(uint32_t arg1, void *arg1_expr,
                              uint32_t arg2, void *arg2_expr,
                              uint32_t ofs, uint32_t len)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;

    /* The symbolic implementation follows the alternative concrete
     * implementation of tcg_gen_deposit_i32 in tcg-op.c (which handles
     * architectures that don't support deposit directly). */

    uint32_t mask = (1u << len) - 1;
    return _sym_build_or(
        _sym_build_and(
            arg1_expr,
            _sym_build_integer(~(mask << ofs), 32)),
        _sym_build_shift_left(
            _sym_build_and(arg2_expr, _sym_build_integer(mask, 32)),
            _sym_build_integer(ofs, 32)));
}

void *HELPER(sym_deposit_i64)(uint64_t arg1, void *arg1_expr,
                              uint64_t arg2, void *arg2_expr,
                              uint64_t ofs, uint64_t len)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;

    /* The symbolic implementation follows the alternative concrete
     * implementation of tcg_gen_deposit_i64 in tcg-op.c (which handles
     * architectures that don't support deposit directly). */

    uint64_t mask = (1ull << len) - 1;
    return _sym_build_or(
        _sym_build_and(
            arg1_expr,
            _sym_build_integer(~(mask << ofs), 64)),
        _sym_build_shift_left(
            _sym_build_and(arg2_expr, _sym_build_integer(mask, 64)),
            _sym_build_integer(ofs, 64)));
}

static void *sym_setcond_internal(CPUArchState *env,
                                  uint64_t arg1, void *arg1_expr,
                                  uint64_t arg2, void *arg2_expr,
                                  int32_t comparison_operator, uint64_t is_taken,
                                  uint8_t result_bits)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS;

    void *condition_symbol = build_and_push_path_constraint_with_concrete(
            env, arg1, arg1_expr, arg2, arg2_expr, comparison_operator, result_bits);

    assert(result_bits > 1);
    return _sym_build_zext(_sym_build_bool_to_bit(condition_symbol),
                           result_bits - 1);
}

void *HELPER(sym_setcond_i32)(CPUArchState *env,
                              uint32_t arg1, void *arg1_expr,
                              uint32_t arg2, void *arg2_expr,
                              int32_t comparison_operator, uint32_t is_taken)
{
    return sym_setcond_internal(
            env, arg1, arg1_expr, arg2, arg2_expr, comparison_operator, is_taken, 32);
}

void *HELPER(sym_setcond_i64)(CPUArchState *env,
                              uint64_t arg1, void *arg1_expr,
                              uint64_t arg2, void *arg2_expr,
                              int32_t comparison_operator, uint64_t is_taken)
{
    return sym_setcond_internal(
            env, arg1, arg1_expr, arg2, arg2_expr, comparison_operator, is_taken, 64);
}

static void *sym_movcond_internal(CPUArchState *env,
                              uint64_t c1, void *c1_expr,
                              uint64_t c2, void *c2_expr,
                              uint64_t v1, void *v1_expr,
                              uint64_t v2, void *v2_expr,
                              int32_t comparison_operator,
                              uint64_t is_taken, uint8_t result_bits)
{
    if (c1_expr == NULL && c2_expr == NULL && v1_expr == NULL && v2_expr == NULL) {
        return NULL;
    }

    /* SymQEMU diagnostic: trace movcond invocations to identify which PCs
     * actually fire the helper. */
    {
        static int trace = -1;
        if (trace < 0) {
            const char *v = getenv("SYMCC_TRACE_MOVCOND");
            trace = (v && v[0] && v[0] != '0') ? 1 : 0;
        }
        if (trace) {
            fprintf(stderr, "[movcond-trace] pc=0x%lx cond=%d is_taken=%lu "
                    "c1=0x%lx c1e=%p c2=0x%lx c2e=%p v1=0x%lx v1e=%p v2=0x%lx v2e=%p\n",
                    (unsigned long)_sym_get_current_pc(),
                    comparison_operator, (unsigned long)is_taken,
                    (unsigned long)c1, c1_expr, (unsigned long)c2, c2_expr,
                    (unsigned long)v1, v1_expr, (unsigned long)v2, v2_expr);
        }
    }

    /* SymQEMU diagnostic: validate non-NULL operand shadows against concrete. */
    if (c1_expr != NULL)
        _sym_check_operand_consistency(c1, c1_expr, _sym_get_current_pc(), "movcond c1");
    if (c2_expr != NULL)
        _sym_check_operand_consistency(c2, c2_expr, _sym_get_current_pc(), "movcond c2");
    if (v1_expr != NULL)
        _sym_check_operand_consistency(v1, v1_expr, _sym_get_current_pc(), "movcond v1");
    if (v2_expr != NULL)
        _sym_check_operand_consistency(v2, v2_expr, _sym_get_current_pc(), "movcond v2");

    /* All operands have the same width (result_bits). Don't try to read it from
     * a sibling expression — any of c1/c2 may be NULL when only v1 or v2 is
     * symbolic. */
    if (c1_expr == NULL) c1_expr = _sym_build_integer(c1, result_bits);
    if (c2_expr == NULL) c2_expr = _sym_build_integer(c2, result_bits);
    if (v1_expr == NULL) v1_expr = _sym_build_integer(v1, result_bits);
    if (v2_expr == NULL) v2_expr = _sym_build_integer(v2, result_bits);

    assert(_sym_bits_helper(c1_expr) == result_bits);
    assert(_sym_bits_helper(c2_expr) == result_bits);
    assert(_sym_bits_helper(v1_expr) == result_bits);
    assert(_sym_bits_helper(v2_expr) == result_bits);

    void *condition_symbol = build_and_push_path_constraint_with_concrete(
            env, c1, c1_expr, c2, c2_expr, comparison_operator, result_bits);

    void *condition_ext = _sym_build_sext(_sym_build_bool_to_bit(condition_symbol),
                                          result_bits - 1);

    assert(_sym_bits_helper(condition_ext) == result_bits);

    /* tcg_gen_movcond semantics: result = cond ? v1 : v2. Standard
     * bit-mask form using SExt(cond) as a 0/-1 mask:
     *
     *     result = v2 ^ ((v1 ^ v2) & m)
     *
     * - cond=1 (m=-1): v2 ^ (v1 ^ v2)     = v1
     * - cond=0 (m=0):  v2 ^ 0             = v2
     *
     * The previous form `(v1 & m) ^ (v2 & m)` simplifies to
     * `(v1 ^ v2) & m`, i.e. "cond ? (v1 ^ v2) : 0" — not a select
     * at all. That was breaking every CMOVcc on a symbolic source:
     * when the condition was false, the symbolic result collapsed
     * to 0 instead of preserving v2, so any subsequent constraint
     * on the cmov result was fed a value disjoint from what the
     * concrete CPU produced. Caused stale-symbolic-value bugs that
     * manifested as off-by-one address mismatches (e.g. cmova
     * %edx,%eax inside a min(eax>>18, 2) clamp).
     */
    void *v1_xor_v2 = _sym_build_xor(v1_expr, v2_expr);
    void *masked = _sym_build_and(v1_xor_v2, condition_ext);
    void *result = _sym_build_xor(v2_expr, masked);

    {
        static int trace = -1;
        if (trace < 0) {
            const char *v = getenv("SYMCC_TRACE_MOVCOND");
            trace = (v && v[0] && v[0] != '0') ? 1 : 0;
        }
        if (trace) {
            fprintf(stderr, "[movcond-trace-out] pc=0x%lx result=%p\n",
                    (unsigned long)_sym_get_current_pc(), result);
        }
    }

    return result;
}

void *HELPER(sym_movcond_i32)(CPUArchState *env,
                              uint32_t c1, void *c1_expr,
                              uint32_t c2, void *c2_expr,
                              uint32_t v1, void *v1_expr,
                              uint32_t v2, void *v2_expr,
                              int32_t comparison_operator,
                              uint32_t is_taken)
{
    return sym_movcond_internal(
            env, c1, c1_expr, c2, c2_expr,v1, v1_expr, v2, v2_expr, comparison_operator, is_taken, 32);
}

void *HELPER(sym_movcond_i64)(CPUArchState *env,
                              uint64_t c1, void *c1_expr,
                              uint64_t c2, void *c2_expr,
                              uint64_t v1, void *v1_expr,
                              uint64_t v2, void *v2_expr,
                              int32_t comparison_operator,
                              uint64_t is_taken)
{
    return sym_movcond_internal(
            env, c1, c1_expr, c2, c2_expr,v1, v1_expr, v2, v2_expr, comparison_operator, is_taken, 64);
}


void HELPER(sym_notify_call)(uint64_t return_address)
{
    _sym_notify_call(return_address);
}

void HELPER(sym_notify_return)(uint64_t return_address)
{
    _sym_notify_ret(return_address);
}

void HELPER(sym_notify_block)(uint64_t block_id)
{
    _sym_notify_basic_block(block_id);
}

/*
 * Garbage collection deferral.
 *
 * The TCG runtime emits gen_helper_sym_collect_garbage() at TB ends, but the
 * actual sweep (erasing entries from the SymCC expression registry) is not
 * safe to perform while any guest CPU is mid-TB on another host thread:
 * those threads may hold raw SymExpr* in TCG-helper C locals across multiple
 * runtime calls, and those locals are not in the GC's reachability set.
 *
 * The actual deferral logic (queueing an async_safe work item on the current
 * CPU so the sweep runs from cpu_loop with start_exclusive) lives in
 * accel/tcg/tcg-runtime-sym-gc.c. We dispatch through a hook pointer so this
 * translation unit does not pull async_safe_run_on_cpu / current_cpu into
 * its symbol closure — the unit test (tests/unit/check-sym-runtime) links
 * against the per-target lib without the cpu_loop machinery, and a direct
 * reference would cascade main.c.o etc. into its link.
 */

void (*sym_gc_request_hook)(void);

void HELPER(sym_collect_garbage)(void)
{
    if (!_sym_collect_garbage_pending()) {
        return;
    }
    if (sym_gc_request_hook) {
        sym_gc_request_hook();
    }
}

/*
 * Stamp the current guest instruction's PC into the symbolic runtime so
 * every Expr created by subsequent helpers gets tagged with it. Emitted
 * once per instruction by the i386 translator. Lets diagnoseUnsatPath
 * walk a poisoned expression tree and report the producing PC for every
 * subexpression instead of the imprecise "TB start" we got before.
 */
void HELPER(sym_set_pc)(uint64_t pc)
{
    _sym_set_current_pc(pc);
}

