/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#ifndef __PROCESS_EXT_BPF_SPAN_FILE_H
#define __PROCESS_EXT_BPF_SPAN_FILE_H

static __always_inline void count_span_file_drop(void)
{
	u32 zero = 0;
	u64 *count = bpf_map_lookup_elem(&enhancement_dropped, &zero);
	if (count)
		__sync_fetch_and_add(count, 1);
}

static __always_inline int span_file_clear_pending(u64 id)
{
	int err = bpf_map_delete_elem(&pending_file_events, &id);
	if (err && err != -2) {
		count_span_file_drop();
		python_context_disable_target();
	}
	return err;
}

/* Synchronous syscall entry snapshots attribution. Never look up a different
 * tool at return, and never invent a path for an unknown descriptor. */
static __always_inline struct event *span_file_begin(unsigned int kind, unsigned int variant)
{
	u64 id = bpf_get_current_pid_tgid();
	int err = span_file_clear_pending(id);
	if (err && err != -2) {
		count_span_file_drop();
		python_context_disable_target();
		return NULL;
	}
	if (!trace_python_async_context ||
	    !(enhancement_event_mask & (1ULL << (kind - 1))) || !is_scope_tracked())
		return NULL;
	u32 zero = 0;
	struct event *e = bpf_map_lookup_elem(&file_event_scratch, &zero);
	if (!e)
		return NULL;
	__builtin_memset(e, 0, __builtin_offsetof(struct event, file_result));
	__builtin_memset(&e->file_result, 0, sizeof(e->file_result));
	fill_python_async_context(e);
	if (e->correlation_source == ASYNC_CORRELATION_NONE)
		return NULL;
	e->type = EVENT_TYPE_FILE_RESULT;
	e->exit_event = false;
	e->pid = id >> 32;
	e->timestamp_ns = bpf_ktime_get_ns();
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	e->file_result.kind = kind;
	e->file_result.variant = variant;
	e->file_result.fd = -1;
	e->file_result.dirfd = -100; /* AT_FDCWD; path remains a syscall argument. */
	return e;
}

static __always_inline int span_file_save(struct event *e, const char *path)
{
	if (!e)
		return 0;
	if (path) {
		long n = bpf_probe_read_user_str(e->file_result.filepath,
			sizeof(e->file_result.filepath), path);
		if (n <= 0 || n >= sizeof(e->file_result.filepath))
			return 0; /* Do not misrepresent a truncated path as exact evidence. */
	}
	u64 id = bpf_get_current_pid_tgid();
	if (bpf_map_update_elem(&pending_file_events, &id, e, BPF_ANY))
		count_span_file_drop();
	return 0;
}

static __always_inline int span_open_enter(const char *path, u64 flags, int dirfd, unsigned int variant)
{
	/* O_TRUNC is also a truncation request; selecting TRUNCATE alone must
 * still observe this path. Do not claim the file previously contained data. */
	bool only_truncate = !(enhancement_event_mask & AS_SELECT_OPEN);
	if (only_truncate && !(flags & 01000))
		return 0;
	struct event *e = span_file_begin(only_truncate ? AS_FILE_TRUNCATE : AS_FILE_OPEN,
		only_truncate ? variant + 2 : variant);
	if (e) { e->file_result.flags = flags; e->file_result.dirfd = dirfd; }
	return span_file_save(e, path);
}

static __always_inline struct event *span_file_fd_begin(unsigned int kind, int fd, unsigned int variant)
{
	struct event *e = span_file_begin(kind, variant);
	if (!e)
		return NULL;
	e->file_result.fd = fd;
	return e;
}

SEC("fexit/security_file_open")
int BPF_PROG(span_open_inst, struct file *file)
{
	u64 ret;
	if (bpf_get_func_ret(ctx, &ret) || (int)ret || !file)
		return 0;
	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct pending_file_open *pending = bpf_map_lookup_elem(&pending_file_opens, &pid_tgid);
	if (!pending)
		return 0;
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	struct super_block *sb = BPF_CORE_READ(inode, i_sb);
	u32 mode = BPF_CORE_READ(inode, i_mode);
	if (!inode || !sb || ((mode & S_IFMT) != S_IFREG && (mode & S_IFMT) != S_IFIFO))
		return 0;
	u32 zero = 0;
	u64 *counter = bpf_map_lookup_elem(&open_file_instance_counter, &zero);
	if (!counter)
		return 0;
	u64 instance_id = __sync_fetch_and_add(counter, 1) + 1;
	if (!instance_id)
		return 0;
	struct open_file_instance instance = {
		.id = instance_id,
		.dev = BPF_CORE_READ(sb, s_dev),
		.ino = BPF_CORE_READ(inode, i_ino),
		.generation = BPF_CORE_READ(inode, i_generation),
		.mode = mode,
	};
	bpf_probe_read_kernel_str(instance.filepath, sizeof(instance.filepath), pending->filepath);
	if (bpf_map_update_elem(&open_file_instances, &file, &instance, BPF_NOEXIST)) {
		count_span_file_drop();
		return 0;
	}
	return 0;
}

SEC("fentry/security_file_free")
int BPF_PROG(span_free_inst, struct file *file)
{
	u64 key = (u64)file;
	int err = bpf_map_delete_elem(&open_file_instances, &key);
	if (err && err != -2) {
		count_span_file_drop();
		python_context_disable_target();
	}
	return 0;
}

static __always_inline int span_file_use_actual(
	struct file *file, unsigned int kind, unsigned int variant)
{
	u64 id = bpf_get_current_pid_tgid();
	struct event *pending = bpf_map_lookup_elem(&pending_file_events, &id);
	if (!pending || pending->type != EVENT_TYPE_FILE_RESULT ||
	    pending->file_result.kind != kind || pending->file_result.variant != variant ||
	    pending->file_result.file_identity_valid != 0 || !file)
		return 0;

	pending->file_result.file_identity_valid = 2;
	u64 file_key = (u64)file;
	struct open_file_instance *instance = bpf_map_lookup_elem(&open_file_instances, &file_key);
	if (!instance || ((instance->mode & S_IFMT) != S_IFREG &&
	    (instance->mode & S_IFMT) != S_IFIFO)) {
		pending->file_result.filepath[0] = '\0';
		if (bpf_map_update_elem(&pending_file_events, &id, pending, BPF_ANY))
			count_span_file_drop();
		return 0;
	}
	pending->file_result.file_instance_id = instance->id;
	pending->file_result.file_dev = instance->dev;
	pending->file_result.file_ino = instance->ino;
	pending->file_result.file_generation = instance->generation;
	pending->file_result.file_identity_valid = 1;
	bpf_probe_read_kernel_str(pending->file_result.filepath,
		sizeof(pending->file_result.filepath), instance->filepath);
	if (bpf_map_update_elem(&pending_file_events, &id, pending, BPF_ANY))
		count_span_file_drop();
	return 0;
}

SEC("fentry/vfs_read")
int BPF_PROG(span_read_file, struct file *file)
{
	return span_file_use_actual(file, AS_FILE_READ, 0);
}

SEC("fentry/vfs_readv")
int BPF_PROG(span_readv_file, struct file *file)
{
	return span_file_use_actual(file, AS_FILE_READ, 0);
}

SEC("fentry/vfs_write")
int BPF_PROG(span_write_file, struct file *file)
{
	return span_file_use_actual(file, AS_FILE_WRITE, 0);
}

SEC("fentry/vfs_writev")
int BPF_PROG(span_writev_file, struct file *file)
{
	return span_file_use_actual(file, AS_FILE_WRITE, 0);
}

SEC("fexit/__fdget")
int BPF_PROG(span_fdget, unsigned int fd)
{
	u64 id = bpf_get_current_pid_tgid();
	struct event *pending = bpf_map_lookup_elem(&pending_file_events, &id);
	if (!pending || pending->type != EVENT_TYPE_FILE_RESULT ||
	    pending->file_result.fd != (int)fd || pending->file_result.file_identity_valid != 0)
		return 0;
	unsigned int kind = pending->file_result.kind;
	if (kind != AS_FILE_READ && kind != AS_FILE_WRITE &&
	    !(kind == AS_FILE_TRUNCATE && pending->file_result.variant == 1))
		return 0;
	u64 file;
	if (bpf_get_func_ret(ctx, &file))
		return 0;
	return span_file_use_actual((struct file *)(file & ~3ULL), kind,
		pending->file_result.variant);
}

static __always_inline int span_file_end(long ret)
{
	u64 end = bpf_ktime_get_ns();
	u64 id = bpf_get_current_pid_tgid();
	struct event *pending = bpf_map_lookup_elem(&pending_file_events, &id);
	if (!pending || pending->type != EVENT_TYPE_FILE_RESULT)
		return 0;
	unsigned int kind = pending->file_result.kind;
	bool needs_actual_file = kind == AS_FILE_READ || kind == AS_FILE_WRITE ||
		(kind == AS_FILE_TRUNCATE && pending->file_result.variant == 1);
	if (needs_actual_file && pending->file_result.file_identity_valid != 1) {
		count_span_file_drop();
		span_file_clear_pending(id);
		return 0;
	}
	if (kind == AS_FILE_READ || kind == AS_FILE_WRITE) {
		u32 zero = 0;
		struct correlated_file_key *key = bpf_map_lookup_elem(&correlated_file_key_scratch, &zero);
		if (key) {
			__builtin_memset(key, 0, sizeof(*key));
			key->process_start_ns = current_process_start_ns();
			key->pid = pending->pid;
			key->tid = pending->tid;
			key->event_type = kind == AS_FILE_READ ? EVENT_TYPE_READ : EVENT_TYPE_WRITE;
			key->syscall_errno = ret < 0 ? -ret : 0;
			key->task_id = pending->task_id;
			key->bound_task_id = pending->bound_task_id;
			key->tool_context = pending->tool_context;
			key->correlation_source = pending->correlation_source;
			key->file_instance_id = pending->file_result.file_instance_id;
			key->file_dev = pending->file_result.file_dev;
			key->file_ino = pending->file_result.file_ino;
			key->file_generation = pending->file_result.file_generation;
			bpf_probe_read_kernel_str(key->filepath, sizeof(key->filepath), pending->file_result.filepath);
			update_correlated_file_agg_map(key, ret > 0 ? ret : 0, pending->timestamp_ns, end);
			/* Publish first. Either unbind sees the aggregate, or this return
			 * observes the completed unbind and schedules a second drain. */
			if (!binding_active(key->bound_task_id, &key->tool_context))
				request_tool_flush(&key->tool_context);
		}
	} else {
		struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
		if (e) {
			if (bpf_probe_read_kernel(e, sizeof(*e), pending) < 0) {
				bpf_ringbuf_discard(e, 0);
				span_file_clear_pending(id);
				return 0;
			}
			e->file_result.result = ret;
			e->duration_ns = bpf_ktime_get_ns() - e->timestamp_ns;
			bpf_ringbuf_submit(e, 0);
		} else {
			count_python_ring_drop();
		}
		if (kind == AS_FILE_OPEN && (pending->file_result.flags & 01000) &&
		    (enhancement_event_mask & AS_SELECT_TRUNCATE)) {
			struct event *trunc = bpf_ringbuf_reserve(&rb, sizeof(*trunc), 0);
			if (trunc) {
				if (bpf_probe_read_kernel(trunc, sizeof(*trunc), pending) < 0) {
					bpf_ringbuf_discard(trunc, 0);
				} else {
					trunc->file_result.kind = AS_FILE_TRUNCATE;
					trunc->file_result.variant += 2;
					trunc->file_result.result = ret;
					trunc->duration_ns = bpf_ktime_get_ns() - trunc->timestamp_ns;
					bpf_ringbuf_submit(trunc, 0);
				}
			} else { count_python_ring_drop(); }
		}
	}
	span_file_clear_pending(id);
	return 0;
}
#endif
