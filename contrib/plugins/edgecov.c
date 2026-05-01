/*
 * edgecov - QEMU TCG plugin that records taken control-flow edges into
 *           an AFL++-style lossy hash map and dumps it to a file at exit.
 *
 * Mechanism (per TB, in execution order):
 *   1. Callback: idx = (prev_pc ^ (cur_tb_start >> 2)) & (map_size - 1);
 *                edgemap[idx] = 1;
 *   2. Inline STORE_U64: prev_pc <- this TB's branch_pc (vaddr of last
 *      instruction of the TB).
 *
 * prev_pc is a per-vCPU scoreboard u64 so no locking is needed for it.
 * edgemap is shared across vCPUs but every store writes the constant 1,
 * so concurrent updates are safe without atomics: a torn byte write of
 * 1 is still 1.
 *
 * Plugin args:
 *   filename=<path>   output path (default: edgemap.bin)
 *   bits=<n>          log2 of map size; map = 1<<n bytes (default: 16)
 *   range=LO-HI       only instrument TBs whose start vaddr is in
 *                     [LO, HI) (half-open). Skips registering both the
 *                     callback and the inline STORE, so excluded code
 *                     runs at zero plugin overhead.
 *
 * License: GNU GPL, version 2 or later.
 */

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <glib.h>

#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static struct qemu_plugin_scoreboard *prev_pc_sb;
static qemu_plugin_u64 prev_pc;

static uint8_t *edgemap;
static uint64_t map_size;
static uint64_t map_mask;

static const char *out_file = "edgemap.bin";

static bool range_set;
static uint64_t range_lo;
static uint64_t range_hi;

static void tb_exec_record(unsigned int cpu_index, void *udata)
{
    uint64_t cur_tb_start = (uint64_t)(uintptr_t)udata;
    uint64_t src = qemu_plugin_u64_get(prev_pc, cpu_index);
    uint64_t idx = (src ^ (cur_tb_start >> 2)) & map_mask;
    edgemap[idx] = 1;
}

static void vcpu_tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    if (n == 0) {
        return;
    }

    uint64_t tb_start = qemu_plugin_tb_vaddr(tb);

    if (range_set && (tb_start < range_lo || tb_start >= range_hi)) {
        return;
    }

    uint64_t branch_pc =
        qemu_plugin_insn_vaddr(qemu_plugin_tb_get_insn(tb, n - 1));

    /*
     * Order matters. Both fire at TB entry, in registration order:
     *   - First the callback reads prev_pc (= previous TB's branch_pc)
     *     and marks the edge into this TB's start.
     *   - Then the inline STORE overwrites prev_pc with this TB's
     *     branch_pc, ready for the next TB.
     */
    qemu_plugin_register_vcpu_tb_exec_cb(tb, tb_exec_record,
                                         QEMU_PLUGIN_CB_NO_REGS,
                                         (void *)(uintptr_t)tb_start);
    qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(
        tb, QEMU_PLUGIN_INLINE_STORE_U64, prev_pc, branch_pc);
}

static void plugin_exit(qemu_plugin_id_t id, void *p)
{
    FILE *fp = fopen(out_file, "wb");
    if (!fp) {
        fprintf(stderr, "edgecov: failed to open %s\n", out_file);
    } else {
        fwrite(edgemap, 1, map_size, fp);
        fclose(fp);
    }

    qemu_plugin_scoreboard_free(prev_pc_sb);
    g_free(edgemap);
}

QEMU_PLUGIN_EXPORT int
qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                    int argc, char **argv)
{
    unsigned int bits = 16;

    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) tokens = g_strsplit(argv[i], "=", 2);
        if (g_strcmp0(tokens[0], "filename") == 0) {
            out_file = g_strdup(tokens[1]);
        } else if (g_strcmp0(tokens[0], "bits") == 0) {
            char *end = NULL;
            unsigned long v = g_ascii_strtoull(tokens[1], &end, 0);
            if (!end || *end != '\0' || v < 1 || v > 32) {
                fprintf(stderr,
                        "edgecov: bits must be in [1, 32], got %s\n",
                        tokens[1]);
                return -1;
            }
            bits = (unsigned int)v;
        } else if (g_strcmp0(tokens[0], "range") == 0) {
            if (!tokens[1] || !*tokens[1]) {
                fprintf(stderr, "edgecov: range= requires LO-HI\n");
                return -1;
            }
            g_auto(GStrv) bounds = g_strsplit(tokens[1], "-", 2);
            if (!bounds[0] || !bounds[1] || bounds[2]) {
                fprintf(stderr,
                        "edgecov: range must be LO-HI, got %s\n",
                        tokens[1]);
                return -1;
            }
            char *end = NULL;
            range_lo = g_ascii_strtoull(bounds[0], &end, 0);
            if (!end || *end != '\0') {
                fprintf(stderr,
                        "edgecov: cannot parse range LO=\"%s\"\n", bounds[0]);
                return -1;
            }
            range_hi = g_ascii_strtoull(bounds[1], &end, 0);
            if (!end || *end != '\0') {
                fprintf(stderr,
                        "edgecov: cannot parse range HI=\"%s\"\n", bounds[1]);
                return -1;
            }
            if (range_lo >= range_hi) {
                fprintf(stderr,
                        "edgecov: range LO (0x%" PRIx64 ") must be < HI "
                        "(0x%" PRIx64 ")\n", range_lo, range_hi);
                return -1;
            }
            range_set = true;
        } else {
            fprintf(stderr, "edgecov: unknown option %s\n", argv[i]);
            return -1;
        }
    }

    map_size = 1ULL << bits;
    map_mask = map_size - 1;
    edgemap = g_malloc0(map_size);

    prev_pc_sb = qemu_plugin_scoreboard_new(sizeof(uint64_t));
    prev_pc = qemu_plugin_scoreboard_u64(prev_pc_sb);

    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans);
    qemu_plugin_register_atexit_cb(id, plugin_exit, NULL);

    return 0;
}
