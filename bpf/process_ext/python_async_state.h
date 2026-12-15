/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#ifndef __PROCESS_EXT_PYTHON_ASYNC_STATE_H
#define __PROCESS_EXT_PYTHON_ASYNC_STATE_H

#define MAX_CONTEXT_RUN_DEPTH 8

struct python_current_task {
	u64 task_id;
	u8 source;
	u8 suppressed;
	u8 reserved[6];
};

struct python_context_run_frame {
	struct python_current_task previous;
	u8 had_previous;
	u8 reserved[7];
};

struct python_context_run_stack {
	struct python_context_run_frame frames[MAX_CONTEXT_RUN_DEPTH];
	u32 depth;
	u32 no_op_depth;
};

struct python_task_parent {
	u64 parent_task_id;
	u8 suppressed;
	u8 reserved[7];
};

struct python_context_task {
	u64 task_id;
	u8 suppressed;
	u8 reserved[7];
};

static __always_inline bool python_span_ids_match(
	const unsigned char left[SPAN_ID_SIZE],
	const unsigned char right[SPAN_ID_SIZE])
{
#pragma unroll
	for (int i = 0; i < SPAN_ID_SIZE; i++) {
		if (left[i] != right[i])
			return false;
	}
	return true;
}

static __always_inline int python_tool_stack_bind(
	struct tool_span_stack *stack, const struct tool_span_context *context)
{
	if (stack->invalid || stack->depth > MAX_TOOL_BINDING_DEPTH) {
		stack->invalid = 1;
		return 1;
	}
	if (stack->depth >= MAX_TOOL_BINDING_DEPTH) {
		if (stack->overflow_depth >= MAX_TOOL_BINDING_DEPTH) {
			stack->invalid = 1;
		} else {
#pragma unroll
			for (unsigned int i = 0; i < MAX_TOOL_BINDING_DEPTH; i++) {
				if (i == stack->overflow_depth)
					__builtin_memcpy(stack->overflow_span_ids[i],
						context->span_id, SPAN_ID_SIZE);
			}
			stack->overflow_depth++;
		}
		return 1;
	}
#pragma unroll
	for (unsigned int i = 0; i < MAX_TOOL_BINDING_DEPTH; i++) {
		if (i == stack->depth)
			stack->contexts[i] = *context;
	}
	stack->depth++;
	return 0;
}

static __always_inline int python_tool_stack_unbind(
	struct tool_span_stack *stack, const unsigned char span_id[SPAN_ID_SIZE])
{
	if (stack->invalid || stack->depth > MAX_TOOL_BINDING_DEPTH ||
	    stack->overflow_depth > MAX_TOOL_BINDING_DEPTH)
		return 0;
	if (stack->overflow_depth) {
		unsigned int top = stack->overflow_depth - 1;
		bool matched = false;
#pragma unroll
		for (unsigned int i = 0; i < MAX_TOOL_BINDING_DEPTH; i++) {
			if (i == top)
				matched = python_span_ids_match(stack->overflow_span_ids[i], span_id);
		}
		if (!matched) {
			stack->invalid = 1;
			return 1;
		}
		stack->overflow_depth = top;
		return 1;
	}
	if (!stack->depth)
		return 0;
	unsigned int top = stack->depth - 1;
	bool matched = false;
#pragma unroll
	for (unsigned int i = 0; i < MAX_TOOL_BINDING_DEPTH; i++) {
		if (i == top)
			matched = python_span_ids_match(stack->contexts[i].span_id, span_id);
	}
	if (!matched) {
		stack->invalid = 1;
		return 1;
	}
	stack->depth = top;
	return 1;
}

static __always_inline int python_context_stack_push(
	struct python_context_run_stack *stack,
	const struct python_current_task *previous)
{
	if (stack->depth > MAX_CONTEXT_RUN_DEPTH)
		return -1;
	if (stack->depth >= MAX_CONTEXT_RUN_DEPTH) {
		stack->no_op_depth++;
		return 0;
	}
#pragma unroll
	for (unsigned int i = 0; i < MAX_CONTEXT_RUN_DEPTH; i++) {
		if (i == stack->depth) {
			struct python_context_run_frame *frame = &stack->frames[i];
			__builtin_memset(frame, 0, sizeof(*frame));
			if (previous) {
				frame->previous = *previous;
				frame->had_previous = 1;
			}
		}
	}
	stack->depth++;
	return 1;
}

static __always_inline int python_context_stack_pop(
	struct python_context_run_stack *stack,
	struct python_context_run_frame *frame)
{
	if (stack->depth > MAX_CONTEXT_RUN_DEPTH)
		return -1;
	if (stack->no_op_depth) {
		stack->no_op_depth--;
		return 0;
	}
	if (!stack->depth)
		return -1;
	unsigned int top = stack->depth - 1;
#pragma unroll
	for (unsigned int i = 0; i < MAX_CONTEXT_RUN_DEPTH; i++) {
		if (i == top)
			*frame = stack->frames[i];
	}
	stack->depth = top;
	return 1;
}

#endif
