// SPDX-License-Identifier: GPL-2.0
//
// ExSIEM kernel-telemetry eBPF probes (Linux).
//
// Emits real-time process-exec and outbound-TCP-connect events to a BPF ring
// buffer, which the Go userland (main.go) drains and re-emits as the KTEL
// NDJSON contract that the agent's exsiem-ktelemetry.js consumer already reads.
//
// DESIGN: attaches to two STABLE kernel tracepoints —
//   * sched/sched_process_exec   (fires on every successful execve, the #1 EDR
//     primitive; gives the new filename + pid)
//   * sock/inet_sock_set_state   (fires on TCP state changes; we keep the
//     SYN_SENT transition = an outbound connection being initiated, with the
//     remote address + port already in host order)
// The tracepoint field layouts are read from the kernel's own format files and
// hard-defined below (offsets verified against /sys/kernel/tracing/events/.../
// format). This deliberately AVOIDS CO-RE / vmlinux.h, so the object compiles
// and loads on hosts WITHOUT /sys/kernel/btf/vmlinux. ppid/exe/user are enriched
// by the userland from /proc. Ring buffer requires kernel >= 5.8.
//
// GPLv2 (required: several bpf helpers are GPL-only).

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define ARGSZ 256
#define KTEL_EXEC 1
#define KTEL_CONNECT 2

struct ktel_event {
    __u32 kind;      // KTEL_EXEC | KTEL_CONNECT
    __u32 pid;       // tgid (userland pid)
    __u32 uid;
    __u32 rport;     // connect: remote port (host order); exec: 0
    __u32 family;    // connect: 4 (AF_INET) | 6 (AF_INET6); exec: 0
    __u8  comm[16];  // current task comm
    __u8  arg[ARGSZ];// exec: filename string; connect: raw remote-address bytes
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");

// ── sched_process_exec ──────────────────────────────────────────────────────
// Field layout from events/sched/sched_process_exec/format:
//   __data_loc char[] filename @8, pid_t pid @12, pid_t old_pid @16.
struct sched_exec_ctx {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    unsigned int   filename;   // __data_loc: (len<<16)|offset
    int            pid;
    int            old_pid;
};

SEC("tracepoint/sched/sched_process_exec")
int ktel_exec(struct sched_exec_ctx *ctx)
{
    struct ktel_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->kind = KTEL_EXEC;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->rport = 0;
    e->family = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    // __data_loc: low 16 bits = byte offset of the string within the record.
    unsigned short foff = (unsigned short)(ctx->filename & 0xffff);
    e->arg[0] = 0;
    bpf_probe_read_kernel_str(&e->arg, sizeof(e->arg), (void *)ctx + foff);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

// ── inet_sock_set_state ─────────────────────────────────────────────────────
// Field layout from events/sock/inet_sock_set_state/format. sport/dport are
// already host-order in this tracepoint; daddr/daddr_v6 are raw IP bytes.
struct inet_state_ctx {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    const void    *skaddr;      // @8
    int            oldstate;    // @16
    int            newstate;    // @20
    __u16          sport;       // @24
    __u16          dport;       // @26
    __u16          family;      // @28
    __u16          protocol;    // @30
    __u8           saddr[4];    // @32
    __u8           daddr[4];    // @36
    __u8           saddr_v6[16];// @40
    __u8           daddr_v6[16];// @56
};

#define TCP_SYN_SENT 2
#define IPPROTO_TCP 6
#define AF_INET 2
#define AF_INET6 10

SEC("tracepoint/sock/inet_sock_set_state")
int ktel_connect(struct inet_state_ctx *ctx)
{
    // Keep only the client-side SYN_SENT transition = a new outbound connect.
    if (ctx->newstate != TCP_SYN_SENT || ctx->protocol != IPPROTO_TCP)
        return 0;
    if (ctx->family != AF_INET && ctx->family != AF_INET6)
        return 0;

    struct ktel_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->kind = KTEL_CONNECT;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->rport = ctx->dport;
    __builtin_memset(&e->arg, 0, sizeof(e->arg));
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    if (ctx->family == AF_INET) {
        e->family = 4;
        __builtin_memcpy(&e->arg[0], ctx->daddr, 4);
    } else {
        e->family = 6;
        __builtin_memcpy(&e->arg[0], ctx->daddr_v6, 16);
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}
