/*
 * exitpoint - QEMU TCG plugin that exits the guest program when a
 *             specific instruction address is reached.
 *
 * Plugin args:
 *   addr=<vaddr>   instruction vaddr at which to exit (required;
 *                  0x-prefixed hex accepted)
 *
 * License: GNU GPL, version 2 or later.
 */

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <glib.h>
#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static uint64_t exit_addr;
static unsigned int registered_count;

static void exitpoint_hit(unsigned int cpu_index, void *udata)
{
    fprintf(stderr, "exitpoint: 0x%" PRIx64 " reached, exiting\n", exit_addr);
    exit(0);
}

static void vcpu_tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        if (qemu_plugin_insn_vaddr(insn) == exit_addr) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, exitpoint_hit,
                                                   QEMU_PLUGIN_CB_NO_REGS,
                                                   NULL);
            registered_count++;
        }
    }
}

static void plugin_exit(qemu_plugin_id_t id, void *p)
{
    if (registered_count == 0) {
        fprintf(stderr,
                "exitpoint: WARNING addr 0x%" PRIx64 " never seen during "
                "translation. Likely causes: (1) PIE/ASLR offset not "
                "applied (run with QEMU_MAPS=1 to find the load base), "
                "(2) wrong instruction boundary, (3) code never reached.\n",
                exit_addr);
    } else {
        fprintf(stderr,
                "exitpoint: addr 0x%" PRIx64 " was instrumented in %u "
                "TB translation(s) but never executed.\n",
                exit_addr, registered_count);
    }
}

QEMU_PLUGIN_EXPORT int
qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                    int argc, char **argv)
{
    bool have_addr = false;

    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) tokens = g_strsplit(argv[i], "=", 2);
        if (g_strcmp0(tokens[0], "addr") == 0) {
            if (!tokens[1] || !*tokens[1]) {
                fprintf(stderr, "exitpoint: addr= requires a value\n");
                return -1;
            }
            char *end = NULL;
            exit_addr = g_ascii_strtoull(tokens[1], &end, 0);
            if (!end || *end != '\0') {
                fprintf(stderr,
                        "exitpoint: cannot parse addr=\"%s\"\n", tokens[1]);
                return -1;
            }
            have_addr = true;
        } else {
            fprintf(stderr, "exitpoint: unknown option %s\n", argv[i]);
            return -1;
        }
    }

    if (!have_addr) {
        fprintf(stderr, "exitpoint: 'addr' argument is required\n");
        return -1;
    }

    fprintf(stderr, "exitpoint: armed at 0x%" PRIx64 "\n", exit_addr);

    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans);
    qemu_plugin_register_atexit_cb(id, plugin_exit, NULL);
    return 0;
}
