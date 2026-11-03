// SPDX-License-Identifier: GPL-2.0
//
// ExSIEM kernel-telemetry eBPF probes (Linux).
//
// Emits real-time process, network, and credential-access events to a BPF ring
// buffer, which the Go userland (main.go) drains and re-emits as the KTEL
// NDJSON contract that the agent's exsiem-ktelemetry.js consumer already reads.
//
// DESIGN: attaches to STABLE kernel tracepoints —
//   * sched/sched_process_exec   (fires on every successful execve, the #1 EDR
//     primitive; gives the new filename + pid)
//   * sock/inet_sock_set_state   (fires on TCP state changes; we keep the
//     SYN_SENT transition = an outbound connection being initiated, with the
//     remote address + port already in host order)
//   * sched/sched_process_exit   (process death; completes exec→exit lineage)
//   * syscalls/sys_enter_ptrace  (one process attaching to another = the Linux
//     credential-theft primitive, T1003)
//   * syscalls/sys_{enter,exit}_{setuid,setreuid,setresuid} (a process
//     changing its uid = privilege change, T1548; entry remembers the request,
//     exit reports the kernel's verdict)
//   * signal/signal_generate     (one process sending a terminate/stop signal
//     to another = killing a security tool T1562.001 / stopping a service T1489)
// The sched/sock/signal probes are regular tracepoints (present everywhere
// ≥5.8); the syscalls probes attach best-effort (some containers hide the
// syscalls group).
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
#define KTEL_EXIT 3
#define KTEL_PTRACE 4
#define KTEL_SETUID 5
#define KTEL_SIGNAL 6
#define KTEL_SETUID_RESULT 7

struct ktel_event {
    __u32 kind;      // KTEL_EXEC | KTEL_CONNECT | KTEL_EXIT | KTEL_PTRACE | KTEL_SETUID | KTEL_SIGNAL | KTEL_SETUID_RESULT
    __u32 pid;       // tgid (sender/current task pid)
    __u32 uid;
    __u32 rport;     // connect: remote port; ptrace/signal: target pid; setuid: new uid; else 0
    __u32 family;    // connect: 4|6; signal: signal number; setuid result: (s32) syscall return; else 0
    __u8  comm[16];  // current (sender) task comm
    __u8  arg[ARGSZ];// exec: filename; connect: raw remote-address bytes; signal: target comm;
                     // setuid result: u32 sc, ruid, euid, suid, uid-after; else empty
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

// ── sched_process_exit ──────────────────────────────────────────────────────
// Completes the process lifecycle (exec → exit) for real-time lineage. Regular
// tracepoint (no syscall group needed).
struct sched_exit_ctx {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    char           comm[16];
    int            pid;
    int            prio;
};

SEC("tracepoint/sched/sched_process_exit")
int ktel_exit(struct sched_exit_ctx *ctx)
{
    // Only the thread-group leader's exit = a real process death (skip threads).
    __u64 pt = bpf_get_current_pid_tgid();
    if ((__u32)(pt >> 32) != (__u32)pt)
        return 0;

    struct ktel_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    e->kind = KTEL_EXIT;
    e->pid = pt >> 32;
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->rport = 0;
    e->family = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->arg[0] = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// ── sys_enter_ptrace ────────────────────────────────────────────────────────
// A process attaching to / reading another via ptrace — the Linux LSASS-equiv
// for credential theft (T1003). Syscall tracepoint: attaches on hosts that
// expose the syscalls tracepoint group (the userland attaches best-effort).
struct sys_enter_ptrace_ctx {
    __u64 _unused;
    __s32 syscall_nr;
    __s32 _pad;
    __s64 request;   // @16
    __s64 pid;       // @24  (target pid)
    __s64 addr;
    __s64 data;
};

SEC("tracepoint/syscalls/sys_enter_ptrace")
int ktel_ptrace(struct sys_enter_ptrace_ctx *ctx)
{
    struct ktel_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    e->kind = KTEL_PTRACE;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->rport = (__u32)ctx->pid; // target pid
    e->family = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->arg[0] = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// ── setuid / setreuid / setresuid: entry + exit ─────────────────────────────
// A process changing its uid (privilege change, T1548). The syscall ENTRY
// tracepoint fires before the kernel decides, so on its own it cannot tell a
// granted setuid(0) from a refused one (EPERM) — 2.1402.0 AGT-15. So the entry
// probes only REMEMBER the request, keyed by the calling thread (the full
// pid_tgid: a syscall's enter and exit always run on the same thread), and the
// matching sys_exit_* probe emits one KTEL_SETUID_RESULT carrying the kernel's
// return value and the caller's real uid after the call.
//
// If the exit tracepoints cannot be attached, userland falls back to the
// attempt-only ktel_setuid program below, whose events say "result not
// observed" — never a guessed outcome.
//
// A thread that never reaches the exit tracepoint (killed mid-syscall) leaves
// its entry behind; the map is an LRU so such leftovers age out instead of
// filling it, and a later call on the same tid overwrites its slot.

#define KTEL_SC_SETUID    1
#define KTEL_SC_SETRESUID 2
#define KTEL_SC_SETREUID  3

struct setuid_req {
    __u32 sc;       // KTEL_SC_*
    __u32 olduid;   // caller's real uid at entry
    __u32 ruid;     // requested (setuid: the uid; setre*/setres*: (u32)-1 = unchanged)
    __u32 euid;
    __u32 suid;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);               // pid_tgid of the calling thread
    __type(value, struct setuid_req);
} setuid_pending SEC(".maps");

// events/syscalls/sys_enter_{setuid,setreuid,setresuid}/format: each argument
// occupies an 8-byte slot from offset 16.
struct sys_enter_uid3_ctx {
    __u64 _unused;
    __s32 syscall_nr;
    __s32 _pad;
    __s64 a0;        // @16  setuid: uid   | setreuid/setresuid: ruid
    __s64 a1;        // @24                  setreuid/setresuid: euid
    __s64 a2;        // @32                  setresuid: suid
};

// events/syscalls/sys_exit_*/format: long ret @16.
struct sys_exit_ctx {
    __u64 _unused;
    __s32 syscall_nr;
    __s32 _pad;
    __s64 ret;       // @16
};

static __always_inline int remember_setuid(__u32 sc, __u32 ruid, __u32 euid, __u32 suid)
{
    __u64 tid = bpf_get_current_pid_tgid();
    struct setuid_req r = {};
    r.sc = sc;
    r.olduid = bpf_get_current_uid_gid() & 0xffffffff;
    r.ruid = ruid;
    r.euid = euid;
    r.suid = suid;
    bpf_map_update_elem(&setuid_pending, &tid, &r, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setuid")
int ktel_setuid_enter(struct sys_enter_uid3_ctx *ctx)
{
    __u32 u = (__u32)ctx->a0;
    return remember_setuid(KTEL_SC_SETUID, u, u, u);
}

SEC("tracepoint/syscalls/sys_enter_setreuid")
int ktel_setreuid_enter(struct sys_enter_uid3_ctx *ctx)
{
    return remember_setuid(KTEL_SC_SETREUID, (__u32)ctx->a0, (__u32)ctx->a1, (__u32)-1);
}

SEC("tracepoint/syscalls/sys_enter_setresuid")
int ktel_setresuid_enter(struct sys_enter_uid3_ctx *ctx)
{
    return remember_setuid(KTEL_SC_SETRESUID, (__u32)ctx->a0, (__u32)ctx->a1, (__u32)ctx->a2);
}

// The one exit handler, shared by all three exit tracepoints: an exit with no
// remembered entry (the probes were attached mid-call, or the entry aged out)
// emits nothing rather than an event with an invented request.
static __always_inline int report_setuid(struct sys_exit_ctx *ctx)
{
    __u64 tid = bpf_get_current_pid_tgid();
    struct setuid_req *r = bpf_map_lookup_elem(&setuid_pending, &tid);
    if (!r)
        return 0;
    struct setuid_req req = *r;
    bpf_map_delete_elem(&setuid_pending, &tid);

    struct ktel_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    e->kind = KTEL_SETUID_RESULT;
    e->pid = tid >> 32;
    e->uid = req.olduid;                         // who asked
    e->rport = req.sc == KTEL_SC_SETUID ? req.ruid : req.euid; // the uid asked for
    e->family = (__u32)(__s32)ctx->ret;          // 0 = granted, -errno = refused
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    __builtin_memset(&e->arg, 0, sizeof(e->arg));
    __u32 after = bpf_get_current_uid_gid() & 0xffffffff;
    __builtin_memcpy(&e->arg[0], &req.sc, 4);
    __builtin_memcpy(&e->arg[4], &req.ruid, 4);
    __builtin_memcpy(&e->arg[8], &req.euid, 4);
    __builtin_memcpy(&e->arg[12], &req.suid, 4);
    __builtin_memcpy(&e->arg[16], &after, 4);    // real uid once the kernel returned
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_setuid")
int ktel_setuid_exit(struct sys_exit_ctx *ctx) { return report_setuid(ctx); }

SEC("tracepoint/syscalls/sys_exit_setreuid")
int ktel_setreuid_exit(struct sys_exit_ctx *ctx) { return report_setuid(ctx); }

SEC("tracepoint/syscalls/sys_exit_setresuid")
int ktel_setresuid_exit(struct sys_exit_ctx *ctx) { return report_setuid(ctx); }

// ── sys_enter_setuid, attempt only (fallback) ──────────────────────────────
// Attached ONLY when the sys_exit_* tracepoints are unavailable. It fires
// before the kernel decides, so `uid` is the caller's uid at the time, `rport`
// the uid requested, and userland labels the event an attempt with an
// unobserved result.
struct sys_enter_setuid_ctx {
    __u64 _unused;
    __s32 syscall_nr;
    __s32 _pad;
    __s64 uid;       // @16  (new uid)
};

SEC("tracepoint/syscalls/sys_enter_setuid")
int ktel_setuid(struct sys_enter_setuid_ctx *ctx)
{
    struct ktel_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    e->kind = KTEL_SETUID;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->rport = (__u32)ctx->uid; // new uid
    e->family = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->arg[0] = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// ── signal/signal_generate ──────────────────────────────────────────────────
// One task delivering a signal to another. The SENDER is `current`; the target
// (comm + pid) is carried in the tracepoint record. We keep only cross-process
// terminate/stop control signals — the primitive behind killing a security tool
// (T1562.001) or stopping a service (T1489). Regular tracepoint (no syscalls
// group), so it attaches broadly like exec/connect/exit.
// Field layout from events/signal/signal_generate/format.
struct signal_gen_ctx {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            sig;         // @8
    int            errno_;      // @12
    int            code;        // @16
    char           comm[16];    // @20  (target task comm)
    int            pid;         // @36  (target pid)
    int            group;       // @40
    int            result;      // @44
};

SEC("tracepoint/signal/signal_generate")
int ktel_signal(struct signal_gen_ctx *ctx)
{
    // Only control/terminate signals — the ones used to kill or halt a process.
    // (2 INT, 3 QUIT, 6 ABRT, 9 KILL, 15 TERM, 19 STOP)
    int sig = ctx->sig;
    if (sig != 2 && sig != 3 && sig != 6 && sig != 9 && sig != 15 && sig != 19)
        return 0;

    __u32 sender = bpf_get_current_pid_tgid() >> 32;
    __u32 target = (__u32)ctx->pid;
    // Skip self-directed signals (a process signalling its own group is noise).
    if (target == sender || target == 0)
        return 0;

    struct ktel_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    e->kind = KTEL_SIGNAL;
    e->pid = sender;
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->rport = target;       // target pid
    e->family = (__u32)sig;  // signal number
    bpf_get_current_comm(&e->comm, sizeof(e->comm)); // sender comm
    __builtin_memset(&e->arg, 0, sizeof(e->arg));
    __builtin_memcpy(&e->arg[0], ctx->comm, sizeof(ctx->comm)); // target comm
    bpf_ringbuf_submit(e, 0);
    return 0;
}
