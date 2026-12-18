/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#ifndef __PROCESS_EXT_PYTHON_ASYNC_CONTEXT_H
#define __PROCESS_EXT_PYTHON_ASYNC_CONTEXT_H

#define MAX_PYTHON_TASKS 8192
#define MAX_TASK_PARENT_DEPTH 8

static __always_inline void count_python_ring_drop(void)
{
	if (!trace_python_async_context)
		return;
	u32 zero = 0;
	u64 *count = bpf_map_lookup_elem(&file_open_dropped, &zero);
	if (count)
		(*count)++;
}

/* Sticky invalidation survives a dropped EXEC/EXIT ring-buffer record. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u32);
} python_target_changed SEC(".maps");

static __always_inline void invalidate_python_target(u32 pid)
{
	if (!trace_python_async_context || !python_target_pid || pid != python_target_pid)
		return;
	u32 zero = 0;
	u32 *changed = bpf_map_lookup_elem(&python_target_changed, &zero);
	if (changed)
		*changed = 1;
}

static __always_inline bool python_context_enabled(void)
{
	if (!trace_python_async_context)
		return false;
	u32 zero = 0;
	u32 *changed = bpf_map_lookup_elem(&python_target_changed, &zero);
	return changed && !*changed; /* 保留了多少上游代码 */
}

struct python_context_key {
	u32 tgid;
	u32 reserved;
	u64 context_id;
};

#include "python_async_state.h"

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, struct python_task_key);
	__type(value, struct tool_span_stack);
} python_task_spans SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, u64);
	__type(value, struct python_current_task);
} python_current_tasks SEC(".maps");

/* The SDK publishes only a selector. Bind/unbind own the trace context,
 * so a copied context cannot keep a completed tool alive in another thread. */
/* All bytes participate in a BPF hash key, including tail padding. */
struct marker_binding_key {
	u64 owner;
	u32 tgid;
	u32 reserved;
	unsigned char span_id[SPAN_ID_SIZE];
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, struct marker_binding_key);
	__type(value, struct tool_span_context);
} marker_bindings SEC(".maps");

struct marker_execution {
	u64 task_id;
	u64 bound_task_id;
	unsigned char span_id[SPAN_ID_SIZE];
	u8 source;
	u8 reserved[7];
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, u64);
	__type(value, struct marker_execution);
} marker_executions SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, struct python_task_key);
	__type(value, struct python_task_parent);
} python_task_parents SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, u64);
	__type(value, struct python_current_task);
} python_copy_context_sources SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, struct python_context_key);
	__type(value, struct python_context_task);
} python_context_tasks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, u64);
	__type(value, struct python_context_run_stack);
} python_context_run_previous SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, u64);
	__type(value, u32);
} python_context_suppressed SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, u64);
	__type(value, u32);
} python_context_active SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PYTHON_TASKS);
	__type(key, u64);
	__type(value, u8);
} python_context_poisoned SEC(".maps");

struct inherited_span {
	struct tool_span_context context;
	u64 owner;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_TRACKED_PIDS);
	__type(key, u32);
	__type(value, struct inherited_span);
} python_process_spans SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TRACKED_PIDS);
	__type(key, u32);
	__type(value, u8);
} python_process_suppressed SEC(".maps");

static __always_inline void count_python_association_drop(void)
{
	u32 zero = 0;
	u64 *count = bpf_map_lookup_elem(&enhancement_dropped, &zero);
	if (count)
		__sync_fetch_and_add(count, 1);
}

static __always_inline void python_context_disable_target(void);
static __always_inline void python_context_poison(u64 pid_tgid);
static __always_inline void python_context_reset_task(u64 pid_tgid);
static __always_inline void python_context_reset_tid(u64 pid_tgid);

static __always_inline int resolve_python_task_span(
	u32 tgid,
	u64 task_id,
	struct tool_span_context *context,
	u64 *bound_task_id,
	u8 *source)
{
	u64 candidate = task_id;

#pragma unroll
	for (int depth = 0; depth < MAX_TASK_PARENT_DEPTH; depth++) {
		struct python_task_key key = {
			.tgid = tgid,
			.task_id = candidate,
		};
		struct tool_span_stack *found = bpf_map_lookup_elem(&python_task_spans, &key);
		if (found && (found->invalid || found->overflow_depth ||
		    found->depth > MAX_TOOL_BINDING_DEPTH))
			return -1;
		if (found && found->depth > 0 && found->depth <= MAX_TOOL_BINDING_DEPTH) {
			unsigned int top = (found->depth - 1) & (MAX_TOOL_BINDING_DEPTH - 1);
			bpf_probe_read_kernel(context, sizeof(*context), &found->contexts[top]);
			*bound_task_id = candidate;
			if (depth > 0 && *source == ASYNC_CORRELATION_TASK)
				*source = ASYNC_CORRELATION_TASK_PARENT;
			return 1;
		}
		struct python_task_parent *parent = bpf_map_lookup_elem(&python_task_parents, &key);
		if (!parent || !parent->parent_task_id)
			break;
		if (parent->suppressed)
			return -1;
		candidate = parent->parent_task_id;
	}
	return 0;
}

/* A fork inherits a reference to the original binding, not its lifetime. */
static __noinline bool binding_active(u64 owner, const struct tool_span_context *context)
{
	if (marker_switches) {
		struct marker_binding_key key = { .owner = owner, .tgid = python_target_pid };
		__builtin_memcpy(key.span_id, context->span_id, SPAN_ID_SIZE);
		struct tool_span_context *live = bpf_map_lookup_elem(&marker_bindings, &key);
		return live && !__builtin_memcmp(live->trace_id, context->trace_id, TRACE_ID_SIZE);
	}
	struct python_task_key key = { .tgid = python_target_pid, .task_id = owner };
	struct tool_span_stack *stack = bpf_map_lookup_elem(&python_task_spans, &key);
	if (!stack || stack->invalid || stack->depth > MAX_TOOL_BINDING_DEPTH)
		return false;
#pragma unroll
	for (int i = 0; i < MAX_TOOL_BINDING_DEPTH; i++)
		if (i < stack->depth && !__builtin_memcmp(&stack->contexts[i], context,
							 TRACE_ID_SIZE + SPAN_ID_SIZE))
			return true;
	return false;
}

static __always_inline void request_tool_flush(const struct tool_span_context *context)
{
	if (!(enhancement_event_mask & (AS_SELECT_READ | AS_SELECT_WRITE)))
		return;
	struct tool_flush *notice = bpf_ringbuf_reserve(&rb, sizeof(*notice), 0);
	if (!notice) {
		count_python_ring_drop();
		return;
	}
	notice->type = EVENT_TYPE_TOOL_FLUSH;
	notice->context = *context;
	bpf_ringbuf_submit(notice, 0);
}

static __always_inline int current_python_span(
	struct tool_span_context *context,
	u64 *task_id,
	u64 *bound_task_id,
	u8 *source)
{
	if (!python_context_enabled())
		return 0;
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 tgid = pid_tgid >> 32;
	if (marker_switches) {
		struct marker_execution *execution = bpf_map_lookup_elem(&marker_executions, &pid_tgid);
		if (!execution)
			goto process_fallback;
		struct marker_binding_key key = {
			.owner = execution->bound_task_id,
			.tgid = tgid,
		};
		__builtin_memcpy(key.span_id, execution->span_id, SPAN_ID_SIZE);
		struct tool_span_context *selected = bpf_map_lookup_elem(&marker_bindings, &key);
		if (!selected)
			return -1;
		*task_id = execution->task_id;
		*bound_task_id = execution->bound_task_id;
		*source = execution->source;
		*context = *selected;
		return 1;
	}
	if (bpf_map_lookup_elem(&python_context_poisoned, &pid_tgid))
		return -1;
	u32 *context_active = bpf_map_lookup_elem(&python_context_active, &pid_tgid);
	if (context_active && *context_active &&
	    !bpf_map_lookup_elem(&python_context_run_previous, &pid_tgid))
		return -1;
	u32 *context_suppressed = bpf_map_lookup_elem(&python_context_suppressed, &pid_tgid);
	if (context_suppressed && *context_suppressed)
		return -1;
	struct python_current_task *current =
		bpf_map_lookup_elem(&python_current_tasks, &pid_tgid);

	if (current) {
		if (current->suppressed)
			return -1;
		u8 resolved_source = current->source;
		*task_id = current->task_id;
		int resolved = resolve_python_task_span(
			tgid,
			current->task_id,
			context,
			bound_task_id,
			&resolved_source);
		if (resolved > 0)
			*source = resolved_source;
		if (resolved)
			return resolved;
	}

process_fallback:
	if (bpf_map_lookup_elem(&python_process_suppressed, &tgid))
		return -1;
	struct inherited_span *inherited = bpf_map_lookup_elem(&python_process_spans, &tgid);
	if (!inherited || !binding_active(inherited->owner, &inherited->context))
		return 0;
	*bound_task_id = inherited->owner;
	*context = inherited->context;
	*source = ASYNC_CORRELATION_PROCESS;
	return 1;
}

/* A child created by a correlated Python tool can execute and exit before
 * userspace consumes its EXEC event and adds the PID to tracked_pids.  The
 * inherited process context is already an exact trace/span association, so it
 * is a stronger admission signal than the eventually-consistent PID filter.
 */
static __always_inline bool has_python_tool_context(void)
{
	struct tool_span_context context = {};
	u64 task_id = 0;
	u64 bound_task_id = 0;
	u8 source = ASYNC_CORRELATION_NONE;

	if (!trace_python_async_context)
		return false;
	return current_python_span(&context, &task_id, &bound_task_id, &source) != 0;
}

static __always_inline void fill_python_async_context(struct event *event)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	event->tid = (u32)pid_tgid;
	event->task_id = 0;
	event->bound_task_id = 0;
	event->correlation_source = ASYNC_CORRELATION_NONE;
	__builtin_memset(&event->tool_context, 0, sizeof(event->tool_context));

	if (!trace_python_async_context)
		return;
	current_python_span(
		&event->tool_context,
		&event->task_id,
		&event->bound_task_id,
		&event->correlation_source);
}

static __always_inline void propagate_python_context_to_child(u32 child_pid)
{
	struct tool_span_context context = {};
	u64 task_id = 0;
	u64 bound_task_id = 0;
	u8 source = ASYNC_CORRELATION_NONE;
	int spans_err = bpf_map_delete_elem(&python_process_spans, &child_pid);
	int suppressed_err = bpf_map_delete_elem(&python_process_suppressed, &child_pid);
	if ((spans_err && spans_err != -2) || (suppressed_err && suppressed_err != -2)) {
		count_python_association_drop();
		python_context_disable_target();
		return;
	}

	if (!trace_python_async_context)
		return;
	int resolved = current_python_span(&context, &task_id, &bound_task_id, &source);
	if (resolved > 0) {
		struct inherited_span child = { .context = context, .owner = bound_task_id };
		if (bpf_map_update_elem(&python_process_spans, &child_pid, &child, BPF_ANY))
			count_python_association_drop();
	} else if (resolved < 0) {
		u8 suppressed = 1;
		if (bpf_map_update_elem(&python_process_suppressed, &child_pid, &suppressed, BPF_ANY))
			count_python_association_drop();
	}
}

/* Each attachment has its own map. Descendants inherit the root identity
 * even when their events are drained after the worker has exited. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct marker_resource);
} worker_resource SEC(".maps");

SEC("uprobe")
int BPF_UPROBE(python_tool_resource, const char *id, const char *type)
{
	u32 zero = 0;
	if (!marker_switches || !python_context_enabled() ||
	    (bpf_get_current_pid_tgid() >> 32) != python_target_pid ||
	    bpf_map_lookup_elem(&worker_resource, &zero))
		return 0;

	struct marker_resource resource = {};
	if (id) {
		long n = bpf_probe_read_user_str(resource.id, sizeof(resource.id), id);
		if (n <= 0)
			return 0; /* A later bind can retry a transient read failure. */
		if (n >= sizeof(resource.id))
			resource.id[0] = 0;
	}
	if (type) {
		long n = bpf_probe_read_user_str(resource.type, sizeof(resource.type), type);
		if (n <= 0)
			return 0;
		if (n >= sizeof(resource.type))
			resource.type[0] = 0;
	}
	bpf_map_update_elem(&worker_resource, &zero, &resource, BPF_NOEXIST);
	return 0;
}

SEC("uprobe")
int BPF_UPROBE(
	python_tool_context_bind,
	u64 task_id,
	const unsigned char *trace_id,
	const unsigned char *span_id,
	u64 trace_flags)
{
	if (!trace_python_async_context || !task_id || !trace_id || !span_id)
		return 0;

	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct python_task_key key = {
		.tgid = pid_tgid >> 32,
		.task_id = task_id,
	};
	struct tool_span_context context = {
		.trace_flags = (u8)trace_flags,
	};
	if (bpf_probe_read_user(context.trace_id, TRACE_ID_SIZE, trace_id) < 0 ||
	    bpf_probe_read_user(context.span_id, SPAN_ID_SIZE, span_id) < 0)
		return 0;

	if (marker_switches) {
		struct marker_binding_key binding = { .owner = task_id, .tgid = key.tgid };
		__builtin_memcpy(binding.span_id, context.span_id, SPAN_ID_SIZE);
		if (bpf_map_update_elem(&marker_bindings, &binding, &context, BPF_NOEXIST)) {
			count_python_association_drop();
			python_context_disable_target();
		}
		return 0;
	}
	struct tool_span_stack updated = {};
	struct tool_span_stack *existing =
		bpf_map_lookup_elem(&python_task_spans, &key);
	if (existing && bpf_probe_read_kernel(&updated, sizeof(updated), existing) < 0) {
		count_python_association_drop();
		python_context_disable_target();
		return 0;
	}
	int suppressed = python_tool_stack_bind(&updated, &context);
	if (suppressed)
		count_python_association_drop();
	if (bpf_map_update_elem(&python_task_spans, &key, &updated, BPF_ANY)) {
		count_python_association_drop();
		python_context_disable_target();
	}
	return 0;
}

SEC("uprobe")
int BPF_UPROBE(
	python_tool_context_unbind,
	u64 task_id,
	const unsigned char *span_id)
{
	if (!trace_python_async_context || !task_id || !span_id)
		return 0;

	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct python_task_key key = {
		.tgid = pid_tgid >> 32,
		.task_id = task_id,
	};
	if (marker_switches) {
		struct marker_binding_key binding = { .owner = task_id, .tgid = key.tgid };
		int rc = bpf_probe_read_user(binding.span_id, SPAN_ID_SIZE, span_id);
		if (!rc) {
			struct tool_span_context *bound = bpf_map_lookup_elem(&marker_bindings, &binding);
			if (!bound)
				return 0;
			struct tool_span_context ended = *bound;
			rc = bpf_map_delete_elem(&marker_bindings, &binding);
			if (!rc)
				request_tool_flush(&ended);
		}
		if (rc && rc != -2) {
			count_python_association_drop();
			python_context_disable_target();
		}
		return 0;
	}
	struct tool_span_stack *existing =
		bpf_map_lookup_elem(&python_task_spans, &key);
	if (!existing || existing->depth > MAX_TOOL_BINDING_DEPTH)
		return 0;

	struct tool_span_stack updated = {};
	unsigned char requested_span_id[SPAN_ID_SIZE] = {};
	if (bpf_probe_read_kernel(&updated, sizeof(updated), existing) < 0 ||
	    bpf_probe_read_user(requested_span_id, SPAN_ID_SIZE, span_id) < 0) {
		count_python_association_drop();
		python_context_disable_target();
		return 0;
	}
	unsigned int previous_depth = updated.depth;
	if (!python_tool_stack_unbind(&updated, requested_span_id))
		return 0;
	int err;
	if (!updated.depth && !updated.overflow_depth && !updated.invalid)
		err = bpf_map_delete_elem(&python_task_spans, &key);
	else
		err = bpf_map_update_elem(&python_task_spans, &key, &updated, BPF_ANY);
	if (err) {
		count_python_association_drop();
		python_context_disable_target();
	} else if (updated.depth < previous_depth) {
		request_tool_flush(&updated.contexts[updated.depth & (MAX_TOOL_BINDING_DEPTH - 1)]);
	}
	return 0;
}

SEC("uprobe")
int BPF_UPROBE(python_tool_context_switch, u64 task_id, u64 bound_task_id,
	       const unsigned char *span_id, u64 source)
{
	u64 tid = bpf_get_current_pid_tgid();
	struct marker_execution next = {
		.task_id = task_id,
		.bound_task_id = bound_task_id,
		.source = (u8)source,
	};
	if (task_id && bound_task_id && span_id &&
	    source >= ASYNC_CORRELATION_TASK && source <= ASYNC_CORRELATION_PY_CONTEXT &&
	    !bpf_probe_read_user(next.span_id, SPAN_ID_SIZE, span_id)) {
		if (!bpf_map_update_elem(&marker_executions, &tid, &next, BPF_ANY))
			return 0;
		count_python_association_drop();
	}
	int err = bpf_map_delete_elem(&marker_executions, &tid);
	if (err && err != -2)
		python_context_disable_target();
	return 0;
}

SEC("uprobe")
int BPF_UPROBE(python_task_step_enter, void *task)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	python_context_reset_task(pid_tgid);
	struct python_current_task current = {
		.task_id = (u64)task,
		.source = ASYNC_CORRELATION_TASK,
	};
	if (bpf_map_update_elem(&python_current_tasks, &pid_tgid, &current, BPF_ANY)) {
		count_python_association_drop();
		python_context_disable_target();
	}
	return 0;
}

SEC("uretprobe")
int BPF_URETPROBE(python_task_step_exit)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	python_context_reset_task(pid_tgid);
	return 0;
}

SEC("uprobe")
int BPF_UPROBE(python_task_init_enter, void *task)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct python_task_key child = {
		.tgid = pid_tgid >> 32,
		.task_id = (u64)task,
	};
	int spans_err = bpf_map_delete_elem(&python_task_spans, &child);
	int parent_err = bpf_map_delete_elem(&python_task_parents, &child);
	if ((spans_err && spans_err != -2) || (parent_err && parent_err != -2)) {
		count_python_association_drop();
		python_context_disable_target();
		return 0;
	}
	struct python_current_task *current =
		bpf_map_lookup_elem(&python_current_tasks, &pid_tgid);
	if (!current || !current->task_id)
		return 0;
	struct tool_span_context context = {};
	u64 task_id = 0, bound_task_id = 0;
	u8 source = ASYNC_CORRELATION_NONE;
	int resolved = current_python_span(&context, &task_id, &bound_task_id, &source);
	struct python_task_parent parent = {
		.parent_task_id = current->task_id,
		.suppressed = resolved < 0 || current->suppressed,
	};
	if (bpf_map_update_elem(&python_task_parents, &child, &parent, BPF_ANY)) {
		count_python_association_drop();
		python_context_disable_target();
	}
	return 0;
}

SEC("uprobe")
int BPF_UPROBE(python_copy_context_enter)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct python_current_task *current =
		bpf_map_lookup_elem(&python_current_tasks, &pid_tgid);
	struct python_current_task source = {};
	if (current)
		source = *current;
	struct tool_span_context context = {};
	u64 task_id = 0, bound_task_id = 0;
	u8 correlation_source = ASYNC_CORRELATION_NONE;
	int resolved = current_python_span(
		&context, &task_id, &bound_task_id, &correlation_source);
	source.suppressed = resolved < 0;
	if (current || resolved < 0) {
		if (bpf_map_update_elem(&python_copy_context_sources, &pid_tgid, &source, BPF_ANY)) {
			count_python_association_drop();
			python_context_disable_target();
		}
	} else {
		int err = bpf_map_delete_elem(&python_copy_context_sources, &pid_tgid);
		if (err && err != -2) {
			count_python_association_drop();
			python_context_disable_target();
		}
	}
	return 0;
}

SEC("uretprobe")
int BPF_URETPROBE(python_copy_context_exit, void *context)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct python_current_task *source =
		bpf_map_lookup_elem(&python_copy_context_sources, &pid_tgid);
	if (context) {
		struct python_context_key key = {
			.tgid = pid_tgid >> 32,
			.context_id = (u64)context,
		};
		if (source) {
			struct python_context_task context_task = {
				.task_id = source->task_id,
				.suppressed = source->suppressed,
			};
			if (bpf_map_update_elem(&python_context_tasks, &key, &context_task, BPF_ANY)) {
				int err = bpf_map_delete_elem(&python_context_tasks, &key);
				count_python_association_drop();
				python_context_poison(pid_tgid);
				python_context_disable_target();
				if (err && err != -2)
					count_python_association_drop();
			}
		} else {
			int err = bpf_map_delete_elem(&python_context_tasks, &key);
			if (err && err != -2) {
				count_python_association_drop();
				python_context_disable_target();
			}
		}
	}
	int err = bpf_map_delete_elem(&python_copy_context_sources, &pid_tgid);
	if (err && err != -2) {
		count_python_association_drop();
		python_context_disable_target();
	}
	return 0;
}

static __always_inline void python_context_disable_target(void)
{
	u32 zero = 0;
	u32 *changed = bpf_map_lookup_elem(&python_target_changed, &zero);
	if (changed)
		*changed = 1;
}

static __always_inline void python_context_poison(u64 pid_tgid)
{
	u8 poisoned = 1;
	if (bpf_map_update_elem(&python_context_poisoned, &pid_tgid, &poisoned, BPF_ANY))
		python_context_disable_target();
}

static __always_inline void python_context_reset_task(u64 pid_tgid)
{
	int err = bpf_map_delete_elem(&python_current_tasks, &pid_tgid);
	if (err && err != -2) {
		count_python_association_drop();
		python_context_disable_target();
	}
}

static __always_inline void python_context_reset_tid(u64 pid_tgid)
{
	bool failed = false;
	int err;
#define RESET_PYTHON_TID_MAP(map_name) do { \
	err = bpf_map_delete_elem(&(map_name), &pid_tgid); \
	if (err && err != -2) \
		failed = true; \
} while (0)
	RESET_PYTHON_TID_MAP(python_current_tasks);
	RESET_PYTHON_TID_MAP(marker_executions);
	RESET_PYTHON_TID_MAP(python_copy_context_sources);
	RESET_PYTHON_TID_MAP(python_context_run_previous);
	RESET_PYTHON_TID_MAP(python_context_suppressed);
	RESET_PYTHON_TID_MAP(python_context_active);
	RESET_PYTHON_TID_MAP(python_context_poisoned);
#undef RESET_PYTHON_TID_MAP
	if (failed) {
		count_python_association_drop();
		python_context_disable_target();
	}
}

static __always_inline void python_context_active_enter(u64 pid_tgid)
{
	u32 *existing = bpf_map_lookup_elem(&python_context_active, &pid_tgid);
	u32 depth = existing ? *existing + 1 : 1;
	if (bpf_map_update_elem(&python_context_active, &pid_tgid, &depth, BPF_ANY))
		python_context_poison(pid_tgid);
}

static __always_inline void python_context_active_exit(u64 pid_tgid)
{
	u32 *existing = bpf_map_lookup_elem(&python_context_active, &pid_tgid);
	if (!existing || !*existing) {
		python_context_poison(pid_tgid);
		return;
	}
	if (*existing > 1) {
		u32 depth = *existing - 1;
		if (bpf_map_update_elem(&python_context_active, &pid_tgid, &depth, BPF_ANY))
			python_context_poison(pid_tgid);
	} else {
		int err = bpf_map_delete_elem(&python_context_active, &pid_tgid);
		if (err && err != -2)
			python_context_poison(pid_tgid);
	}
}

static __always_inline void python_context_suppress_enter(u64 pid_tgid)
{
	u32 *existing = bpf_map_lookup_elem(&python_context_suppressed, &pid_tgid);
	u32 depth = existing ? *existing + 1 : 1;
	if (bpf_map_update_elem(&python_context_suppressed, &pid_tgid, &depth, BPF_ANY)) {
		count_python_association_drop();
		python_context_poison(pid_tgid);
	}
}

static __always_inline void python_context_suppress_exit(u64 pid_tgid)
{
	u32 *existing = bpf_map_lookup_elem(&python_context_suppressed, &pid_tgid);
	if (!existing || !*existing) {
		python_context_poison(pid_tgid);
		return;
	}
	if (*existing > 1) {
		u32 depth = *existing - 1;
		if (bpf_map_update_elem(&python_context_suppressed, &pid_tgid, &depth, BPF_ANY))
			python_context_poison(pid_tgid);
	} else {
		int err = bpf_map_delete_elem(&python_context_suppressed, &pid_tgid);
		if (err && err != -2)
			python_context_poison(pid_tgid);
	}
}

SEC("uprobe")
int BPF_UPROBE(python_context_run_enter, void *context)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct python_context_run_stack *previous_stack =
		bpf_map_lookup_elem(&python_context_run_previous, &pid_tgid);
	u32 *previous_active = bpf_map_lookup_elem(&python_context_active, &pid_tgid);
	if (!previous_stack && (!previous_active || !*previous_active)) {
		int err = bpf_map_delete_elem(&python_context_poisoned, &pid_tgid);
		if (err && err != -2) {
			count_python_association_drop();
			python_context_disable_target();
		}
	}
	python_context_active_enter(pid_tgid);
	struct python_context_key key = {
		.tgid = pid_tgid >> 32,
		.context_id = (u64)context,
	};
	struct python_context_task *source_task = bpf_map_lookup_elem(&python_context_tasks, &key);
	struct python_context_run_stack updated = {};
	struct python_context_run_stack *existing =
		bpf_map_lookup_elem(&python_context_run_previous, &pid_tgid);
	if (existing && bpf_probe_read_kernel(&updated, sizeof(updated), existing) < 0) {
		python_context_poison(pid_tgid);
		return 0;
	}
	struct python_current_task *previous =
		bpf_map_lookup_elem(&python_current_tasks, &pid_tgid);
	int pushed = python_context_stack_push(&updated, previous);
	if (pushed < 0) {
		python_context_poison(pid_tgid);
		count_python_association_drop();
		return 0;
	}
	if (!pushed) {
		python_context_suppress_enter(pid_tgid);
		count_python_association_drop();
	}
	if (bpf_map_update_elem(&python_context_run_previous, &pid_tgid, &updated, BPF_ANY)) {
		int err = bpf_map_delete_elem(&python_context_run_previous, &pid_tgid);
		count_python_association_drop();
		python_context_poison(pid_tgid);
		if (err && err != -2)
			python_context_disable_target();
		return 0;
	}
	if (pushed > 0 && source_task) {
		struct python_current_task current = {
			.task_id = source_task->task_id,
			.source = ASYNC_CORRELATION_PY_CONTEXT,
			.suppressed = source_task->suppressed,
		};
		if (bpf_map_update_elem(&python_current_tasks, &pid_tgid, &current, BPF_ANY)) {
			count_python_association_drop();
			python_context_poison(pid_tgid);
		}
	}
	return 0;
}

SEC("uretprobe")
int BPF_URETPROBE(python_context_run_exit)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct python_context_run_stack *existing =
		bpf_map_lookup_elem(&python_context_run_previous, &pid_tgid);
	if (!existing) {
		python_context_poison(pid_tgid);
		return 0;
	}
	struct python_context_run_stack updated = {};
	if (bpf_probe_read_kernel(&updated, sizeof(updated), existing) < 0) {
		python_context_poison(pid_tgid);
		return 0;
	}
	struct python_context_run_frame frame = {};
	int popped = python_context_stack_pop(&updated, &frame);
	if (popped < 0) {
		python_context_poison(pid_tgid);
		return 0;
	}
	if (!popped) {
		python_context_suppress_exit(pid_tgid);
	} else if (frame.had_previous) {
		if (bpf_map_update_elem(&python_current_tasks, &pid_tgid, &frame.previous, BPF_ANY))
			python_context_poison(pid_tgid);
	} else {
		int err = bpf_map_delete_elem(&python_current_tasks, &pid_tgid);
		if (err && err != -2)
			python_context_poison(pid_tgid);
	}
	if (updated.depth || updated.no_op_depth) {
		if (bpf_map_update_elem(&python_context_run_previous, &pid_tgid, &updated, BPF_ANY)) {
			python_context_poison(pid_tgid);
			return 0;
		}
	} else {
		int err = bpf_map_delete_elem(&python_context_run_previous, &pid_tgid);
		if (err && err != -2) {
			python_context_poison(pid_tgid);
			return 0;
		}
	}
	python_context_active_exit(pid_tgid);
	return 0;
}

#endif /* __PROCESS_EXT_PYTHON_ASYNC_CONTEXT_H */
