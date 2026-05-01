/*
 * edgecov - QEMU TCG plugin that records the set of control-flow edges
 *           taken during execution and dumps them to a file at exit.
 *
 * An edge is the pair (branch_pc, dest_pc), where branch_pc is the
 * vaddr of the last instruction of the source translation block (the
 * branch site, matching symqemu's path-constraint site_id) and dest_pc
 * is the vaddr of the first instruction of the destination TB.
 *
 * Output format (default, text):
 *   one edge per line, "0x<from>,0x<to>\n"
 * Output format (binary=true):
 *   8-byte magic "QEDGE001", then uint64_t count, then count *
 *   {uint64_t from, uint64_t to} records, all little-endian-as-host.
 *
 * Plugin args:
 *   filename=<path>   output path (default: edges.txt)
 *   binary=on|off     write binary format (default: off)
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

typedef struct {
    uint64_t from;
    uint64_t to;
} Edge;

typedef struct {
    uint64_t tb_start;
    uint64_t last_insn_pc;
} TBInfo;

typedef struct {
    uint64_t last_branch_pc;
    bool has_prev;
} CPUEdgeState;

static GHashTable *edges;
static GMutex edges_lock;

static GArray *cpu_states;
static GRWLock cpu_states_lock;

static GPtrArray *tb_infos;
static GMutex tb_infos_lock;

static const char *out_file = "edges.txt";
static bool binary_format;

static guint edge_hash(gconstpointer key)
{
    const Edge *e = key;
    uint64_t h = e->from * 0x9E3779B97F4A7C15ULL ^ e->to;
    h ^= h >> 33;
    h *= 0xC4CEB9FE1A85EC53ULL;
    h ^= h >> 33;
    return (guint)h;
}

static gboolean edge_equal(gconstpointer a, gconstpointer b)
{
    const Edge *ea = a;
    const Edge *eb = b;
    return ea->from == eb->from && ea->to == eb->to;
}

static CPUEdgeState *get_cpu_state(unsigned int cpu_index)
{
    CPUEdgeState *s;
    g_rw_lock_reader_lock(&cpu_states_lock);
    s = &g_array_index(cpu_states, CPUEdgeState, cpu_index);
    g_rw_lock_reader_unlock(&cpu_states_lock);
    return s;
}

static void vcpu_init(qemu_plugin_id_t id, unsigned int vcpu_index)
{
    CPUEdgeState *s;

    g_rw_lock_writer_lock(&cpu_states_lock);
    if (vcpu_index >= cpu_states->len) {
        g_array_set_size(cpu_states, vcpu_index + 1);
    }
    g_rw_lock_writer_unlock(&cpu_states_lock);

    s = get_cpu_state(vcpu_index);
    s->has_prev = false;
    s->last_branch_pc = 0;
}

static void vcpu_tb_exec(unsigned int cpu_index, void *udata)
{
    TBInfo *tb_info = udata;
    CPUEdgeState *cpu = get_cpu_state(cpu_index);

    if (cpu->has_prev) {
        Edge probe = { cpu->last_branch_pc, tb_info->tb_start };
        g_mutex_lock(&edges_lock);
        if (!g_hash_table_contains(edges, &probe)) {
            Edge *e = g_new(Edge, 1);
            *e = probe;
            g_hash_table_add(edges, e);
        }
        g_mutex_unlock(&edges_lock);
    }

    cpu->last_branch_pc = tb_info->last_insn_pc;
    cpu->has_prev = true;
}

static void vcpu_tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    if (n == 0) {
        return;
    }

    TBInfo *info = g_new0(TBInfo, 1);
    info->tb_start = qemu_plugin_tb_vaddr(tb);
    info->last_insn_pc =
        qemu_plugin_insn_vaddr(qemu_plugin_tb_get_insn(tb, n - 1));

    g_mutex_lock(&tb_infos_lock);
    g_ptr_array_add(tb_infos, info);
    g_mutex_unlock(&tb_infos_lock);

    qemu_plugin_register_vcpu_tb_exec_cb(tb, vcpu_tb_exec,
                                         QEMU_PLUGIN_CB_NO_REGS,
                                         info);
}

static void plugin_exit(qemu_plugin_id_t id, void *p)
{
    FILE *fp = fopen(out_file, binary_format ? "wb" : "w");
    if (!fp) {
        fprintf(stderr, "edgecov: failed to open %s\n", out_file);
        return;
    }

    g_mutex_lock(&edges_lock);

    GHashTableIter iter;
    gpointer key;
    g_hash_table_iter_init(&iter, edges);

    if (binary_format) {
        const char magic[8] = { 'Q', 'E', 'D', 'G', 'E', '0', '0', '1' };
        uint64_t count = g_hash_table_size(edges);
        fwrite(magic, 1, sizeof(magic), fp);
        fwrite(&count, sizeof(count), 1, fp);
        while (g_hash_table_iter_next(&iter, &key, NULL)) {
            const Edge *e = key;
            fwrite(e, sizeof(*e), 1, fp);
        }
    } else {
        while (g_hash_table_iter_next(&iter, &key, NULL)) {
            const Edge *e = key;
            fprintf(fp, "0x%" PRIx64 ",0x%" PRIx64 "\n", e->from, e->to);
        }
    }

    g_mutex_unlock(&edges_lock);
    fclose(fp);

    g_hash_table_destroy(edges);
    g_ptr_array_free(tb_infos, true);
    g_array_free(cpu_states, true);
}

QEMU_PLUGIN_EXPORT int
qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                    int argc, char **argv)
{
    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) tokens = g_strsplit(argv[i], "=", 2);
        if (g_strcmp0(tokens[0], "filename") == 0) {
            out_file = g_strdup(tokens[1]);
        } else if (g_strcmp0(tokens[0], "binary") == 0) {
            if (!qemu_plugin_bool_parse(tokens[0], tokens[1],
                                        &binary_format)) {
                fprintf(stderr, "edgecov: invalid bool for binary: %s\n",
                        tokens[1]);
                return -1;
            }
        } else {
            fprintf(stderr, "edgecov: unknown option %s\n", argv[i]);
            return -1;
        }
    }

    edges = g_hash_table_new_full(edge_hash, edge_equal, g_free, NULL);
    tb_infos = g_ptr_array_new_with_free_func(g_free);
    cpu_states = g_array_sized_new(true, true, sizeof(CPUEdgeState),
                                   info->system_emulation ?
                                       info->system.max_vcpus : 1);

    qemu_plugin_register_vcpu_init_cb(id, vcpu_init);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans);
    qemu_plugin_register_atexit_cb(id, plugin_exit, NULL);

    return 0;
}
