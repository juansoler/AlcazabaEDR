// SPDX-License-Identifier: GPL-2.0
// AlcazabaEDR / Sentinel CO-RE eBPF + BPF LSM Security Program
// Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c sentinel_lsm.bpf.c -o sentinel_lsm.bpf.o

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM 1
#define SIGKILL 9
#define SIGTERM 15
#define SIGSTOP 19
#define TASK_COMM_LEN 16
#define MAX_PATH_LEN 128

struct sentinel_exec_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    char comm[TASK_COMM_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} exec_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} sentinel_config SEC(".maps");

// Key 0: sentinel_agent_pid
// Key 1: enforce_mode (0 = observe, 1 = enforce)
// Key 2: anti_tamper_enabled (0 = off, 1 = on)

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);   // inode number
    __type(value, __u8);  // 1 = blocked exec, 2 = protected file
} policy_inodes SEC(".maps");

static __always_inline __u32 get_cfg(__u32 key) {
    __u32 *val = bpf_map_lookup_elem(&sentinel_config, &key);
    return val ? *val : 0;
}

SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx) {
    struct sentinel_exec_event *ev;
    ev = bpf_ringbuf_reserve(&exec_events, sizeof(*ev), 0);
    if (!ev)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    ev->ts_ns = bpf_ktime_get_ns();
    ev->pid = pid_tgid >> 32;
    ev->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    ev->ppid = BPF_CORE_READ(task, real_parent, tgid);
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(sentinel_bprm_check, struct linux_binprm *bprm, int ret) {
    if (ret != 0)
        return ret;
    if (get_cfg(1) == 0)
        return 0;

    __u64 ino = BPF_CORE_READ(bprm, file, f_inode, i_ino);
    __u8 *policy = bpf_map_lookup_elem(&policy_inodes, &ino);
    if (policy && *policy == 1)
        return -EPERM;

    return 0;
}

SEC("lsm/task_kill")
int BPF_PROG(sentinel_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred, int ret) {
    if (ret != 0)
        return ret;
    if (get_cfg(2) == 0)
        return 0;

    __u32 protected_pid = get_cfg(0);
    if (protected_pid == 0)
        return 0;

    __u32 target_pid = BPF_CORE_READ(p, tgid);
    if (target_pid != protected_pid)
        return 0;

    if (sig == SIGKILL || sig == SIGTERM || sig == SIGSTOP) {
        __u32 sender_pid = bpf_get_current_pid_tgid() >> 32;
        if (sender_pid != protected_pid)
            return -EPERM;
    }
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(sentinel_file_open, struct file *file, int ret) {
    if (ret != 0)
        return ret;
    if (get_cfg(2) == 0)
        return 0;

    __u32 protected_pid = get_cfg(0);
    __u32 caller_pid = bpf_get_current_pid_tgid() >> 32;
    if (protected_pid != 0 && caller_pid == protected_pid)
        return 0;

    // Deny write opens on protected Sentinel config/quarantine/vault inodes.
    unsigned int flags = BPF_CORE_READ(file, f_flags);
    if ((flags & 3) == 0) // O_RDONLY
        return 0;

    __u64 ino = BPF_CORE_READ(file, f_inode, i_ino);
    __u8 *policy = bpf_map_lookup_elem(&policy_inodes, &ino);
    if (policy && *policy == 2)
        return -EPERM;

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
