/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#ifndef __PROCESS_EXT_BPF_FILE_DESCRIPTORS_H
#define __PROCESS_EXT_BPF_FILE_DESCRIPTORS_H

/* The open probes already checked scope and PID. Save the path for
 * span_open_inst only when a later operation needs the file identity. */
static __always_inline void track_file_open_enter(const char *user_path)
{
	if (!(enhancement_event_mask & (AS_SELECT_READ | AS_SELECT_WRITE | AS_SELECT_TRUNCATE)))
		return;

	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct pending_file_open pending = {};
	long n = bpf_probe_read_user_str(
		pending.filepath,
		sizeof(pending.filepath),
		user_path);
	if (n <= 0 || n >= sizeof(pending.filepath))
		return;
	bpf_map_update_elem(&pending_file_opens, &pid_tgid, &pending, BPF_ANY);
}

static __always_inline int track_file_open_exit(long ret)
{
	if (enhancement_event_mask & (AS_SELECT_READ | AS_SELECT_WRITE | AS_SELECT_TRUNCATE)) {
		u64 pid_tgid = bpf_get_current_pid_tgid();
		bpf_map_delete_elem(&pending_file_opens, &pid_tgid);
	}
	return span_file_end(ret);
}

SEC("tp/syscalls/sys_exit_openat")
int trace_openat_exit(struct trace_event_raw_sys_exit *ctx)
{
	return track_file_open_exit(ctx->ret);
}

SEC("tp/syscalls/sys_exit_open")
int trace_open_exit(struct trace_event_raw_sys_exit *ctx)
{
	return track_file_open_exit(ctx->ret);
}

SEC("tp/syscalls/sys_enter_openat2")
int trace_openat2_enter(struct trace_event_raw_sys_enter *ctx)
{
	if (!trace_python_async_context || !is_scope_tracked() ||
	    (!is_pid_tracked() && !has_python_tool_context()))
		return 0;
	/* Only flags are used; open_how is size-versioned. */
	u64 flags = 0;
	if (ctx->args[3] < 24 || bpf_probe_read_user(&flags, sizeof(flags), (void *)ctx->args[2]) < 0)
		return 0;
	const char *path = (const char *)ctx->args[1];
	track_file_open_enter(path);
	return span_open_enter(path, flags, ctx->args[0], 2);
}

SEC("tp/syscalls/sys_exit_openat2")
int trace_openat2_exit(struct trace_event_raw_sys_exit *ctx)
{
	return track_file_open_exit(ctx->ret);
}

#endif /* __PROCESS_EXT_BPF_FILE_DESCRIPTORS_H */
