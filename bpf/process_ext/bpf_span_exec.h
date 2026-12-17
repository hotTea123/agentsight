/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#ifndef __PROCESS_EXT_BPF_SPAN_EXEC_H
#define __PROCESS_EXT_BPF_SPAN_EXEC_H

/* Multiple threads may try exec concurrently. Only sched_process_exec commits
 * a replacement, and old_pid identifies the calling thread before de_thread. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TRACKED_PIDS);
	__type(key, u32);
	__type(value, struct span_exec);
} pending_execs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TRACKED_PIDS);
	__type(key, u32);
	__type(value, struct span_exec);
} running_execs SEC(".maps");

struct exec_scratch {
	struct span_exec event;
	/* Space for one fixed-size string read even at the last byte. */
	char args[2 * MAX_COMMAND_LEN];
};
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct exec_scratch);
} exec_scratch SEC(".maps");

/* Read argv only, never bytes beyond its terminating NULL into envp. Count
 * each separator and the final NUL, including the exact 256-byte boundary. */
static __noinline void read_exec_argv(struct exec_scratch *scratch, const char *const *argv)
{
	struct span_exec *e = &scratch->event;
	unsigned int used = 0;
	__builtin_memset(scratch->args, 0, MAX_COMMAND_LEN);
	e->command_truncated = true;
#pragma clang loop unroll(disable)
	for (int i = 0; i <= MAX_COMMAND_LEN; i++) {
		const char *arg;
		if (bpf_probe_read_user(&arg, sizeof(arg), &argv[i]))
			break;
		if (!arg) {
			e->command_truncated = false;
			break;
		}
		if (used >= MAX_COMMAND_LEN)
			break;
		long n = bpf_probe_read_user_str(scratch->args + used, MAX_COMMAND_LEN + 1, arg);
		if (n <= 0 || n > MAX_COMMAND_LEN + 1)
			break;
		used += n;
		if (used > MAX_COMMAND_LEN) {
			used = MAX_COMMAND_LEN;
			break;
		}
	}
	e->arg_len = used;
	__builtin_memcpy(e->full_command, scratch->args, MAX_COMMAND_LEN);
	e->full_command[MAX_COMMAND_LEN - 1] = 0;
}

static __always_inline int span_exec_enter(const char *path, const char *const *argv,
	bool at, int dirfd, u32 flags)
{
	u64 start = bpf_ktime_get_ns();
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32, tid = (u32)id, zero = 0;
	if (!is_scope_tracked())
		return 0;
	struct exec_scratch *scratch = bpf_map_lookup_elem(&exec_scratch, &zero);
	if (!scratch)
		return 0;
	struct span_exec *e = &scratch->event;
	__builtin_memset(e, 0, sizeof(*e));
	int found = current_python_span(&e->tool_context, &e->task_id,
					&e->bound_task_id, &e->correlation_source);
	/* Even an unbound replacement closes the old segment on success. */
	if (found <= 0 && !bpf_map_lookup_elem(&running_execs, &pid))
		return 0;
	e->type = EVENT_TYPE_SPAN_EXEC;
	e->timestamp_ns = start;
	e->pid = pid;
	e->tid = tid;
	if (found > 0) {
		struct task_struct *task = (struct task_struct *)bpf_get_current_task();
		e->ppid = BPF_CORE_READ(task, real_parent, tgid);
		e->execveat = at;
		e->dirfd = dirfd;
		e->flags = flags;
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		long n = bpf_probe_read_user_str(e->filename, sizeof(e->filename), path);
		e->filename_truncated = n <= 0 || n > MAX_FILENAME_LEN;
		e->filename[MAX_FILENAME_LEN - 1] = 0;
		read_exec_argv(scratch, argv);
	}
	if (bpf_map_update_elem(&pending_execs, &tid, e, BPF_ANY))
		count_python_association_drop();
	return 0;
}

SEC("tp/syscalls/sys_enter_execve")
int execve_enter(struct trace_event_raw_sys_enter *ctx)
{
	return span_exec_enter((void *)ctx->args[0], (void *)ctx->args[1], false, -100, 0);
}

SEC("tp/syscalls/sys_enter_execveat")
int execveat_enter(struct trace_event_raw_sys_enter *ctx)
{
	return span_exec_enter((void *)ctx->args[1], (void *)ctx->args[2], true,
			       (int)ctx->args[0], (u32)ctx->args[4]);
}

static __always_inline void emit_span_exec(struct span_exec *e, u64 end, int result)
{
	if (!e->correlation_source)
		return;
	e->result = result;
	e->duration_ns = end - e->timestamp_ns;
	if (bpf_ringbuf_output(&rb, e, sizeof(*e), 0))
		count_python_ring_drop();
}

static __always_inline int span_exec_return(long result)
{
	if (result >= 0)
		return 0; /* Success was handled by sched_process_exec. */
	u64 end = bpf_ktime_get_ns();
	u32 tid = (u32)bpf_get_current_pid_tgid();
	struct span_exec *e = bpf_map_lookup_elem(&pending_execs, &tid);
	if (e) {
		emit_span_exec(e, end, result);
		bpf_map_delete_elem(&pending_execs, &tid);
	}
	return 0;
}

SEC("tp/syscalls/sys_exit_execve")
int execve_exit(struct trace_event_raw_sys_exit *ctx)
{
	return span_exec_return(ctx->ret);
}

SEC("tp/syscalls/sys_exit_execveat")
int execveat_exit(struct trace_event_raw_sys_exit *ctx)
{
	return span_exec_return(ctx->ret);
}

static __always_inline void finish_running_exec(u32 pid, u64 end)
{
	struct span_exec *running = bpf_map_lookup_elem(&running_execs, &pid);
	if (!running)
		return;
	/* Several threads may see signal->live == 0 during exit_group.
	 * Only the thread that removes this image can publish its snapshot. */
	u32 zero = 0;
	struct exec_scratch *scratch = bpf_map_lookup_elem(&exec_scratch, &zero);
	if (scratch && !bpf_probe_read_kernel(&scratch->event, sizeof(*running), running)) {
		if (!bpf_map_delete_elem(&running_execs, &pid))
			emit_span_exec(&scratch->event, end, 0);
	} else if (!bpf_map_delete_elem(&running_execs, &pid)) {
		count_python_association_drop();
	}
}

/* Entry probes cannot fault in argv pages. After a successful load the
 * kernel also provides an exact, contiguous argv range in the new mm. Use
 * it only to recover an incomplete read, never to sample envp. */
static __always_inline void recover_exec_argv(struct span_exec *e)
{
	if (!e->command_truncated || e->arg_len >= MAX_COMMAND_LEN)
		return;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *mm = BPF_CORE_READ(task, mm);
	unsigned long start = BPF_CORE_READ(mm, arg_start);
	unsigned long end = BPF_CORE_READ(mm, arg_end);
	if (!start || end <= start)
		return;
	unsigned long len = end - start;
	u32 n = len > MAX_COMMAND_LEN ? MAX_COMMAND_LEN : len;
	u32 zero = 0;
	struct exec_scratch *scratch = bpf_map_lookup_elem(&exec_scratch, &zero);
	if (!scratch || !n || n > MAX_COMMAND_LEN)
		return;
	__builtin_memset(scratch->args, 0, MAX_COMMAND_LEN);
	if (bpf_probe_read_user(scratch->args, n, (void *)start))
		return;
	__builtin_memcpy(e->full_command, scratch->args, MAX_COMMAND_LEN);
	e->full_command[MAX_COMMAND_LEN - 1] = 0;
	e->arg_len = n;
	e->command_truncated = len > MAX_COMMAND_LEN;
}

static __always_inline void commit_span_exec(u32 pid, u32 old_tid)
{
	struct span_exec *e = bpf_map_lookup_elem(&pending_execs, &old_tid);
	if (!e) {
		/* Never extend an old image across an unobserved replacement. */
		if (!bpf_map_delete_elem(&running_execs, &pid))
			count_python_association_drop();
		return;
	}
	finish_running_exec(pid, e->timestamp_ns);
	if (e->correlation_source) {
		recover_exec_argv(e);
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		if (bpf_map_update_elem(&running_execs, &pid, e, BPF_ANY))
			count_python_association_drop();
	}
	bpf_map_delete_elem(&pending_execs, &old_tid);
}
#endif
