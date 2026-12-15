/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include "process.h"

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint8_t u8;
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#include "process_ext/python_async_state.h"

static struct tool_span_context context(unsigned char id)
{
	struct tool_span_context value = {};
	memset(value.span_id, id, SPAN_ID_SIZE);
	return value;
}

static void bind(struct tool_span_stack *stack, unsigned char id)
{
	struct tool_span_context value = context(id);
	python_tool_stack_bind(stack, &value);
}

static void unbind(struct tool_span_stack *stack, unsigned char id)
{
	unsigned char span_id[SPAN_ID_SIZE];
	memset(span_id, id, sizeof(span_id));
	python_tool_stack_unbind(stack, span_id);
}

int main(void)
{
	struct tool_span_stack stack = {};
	for (unsigned char id = 1; id <= 8; id++)
		bind(&stack, id);
	assert(stack.depth == 8 && !stack.overflow_depth && !stack.invalid);
	bind(&stack, 9);
	bind(&stack, 10);
	assert(stack.overflow_depth == 2);
	unbind(&stack, 9);
	assert(stack.invalid && stack.overflow_depth == 2);
	unbind(&stack, 10);
	unbind(&stack, 9);
	assert(stack.invalid && stack.overflow_depth == 2 && stack.depth == 8);

	memset(&stack, 0, sizeof(stack));
	for (unsigned char id = 1; id <= 10; id++)
		bind(&stack, id);
	unbind(&stack, 10);
	assert(stack.overflow_depth == 1 && !stack.invalid);
	unbind(&stack, 9);
	assert(!stack.overflow_depth && !stack.invalid && stack.depth == 8);
	unbind(&stack, 9);
	assert(stack.invalid && stack.depth == 8);
	unbind(&stack, 8);
	assert(stack.invalid && stack.depth == 8);

	memset(&stack, 0, sizeof(stack));
	for (unsigned char id = 1; id <= 8; id++)
		bind(&stack, id);
	unbind(&stack, 7);
	assert(stack.invalid && stack.depth == 8);
	unbind(&stack, 8);
	assert(stack.invalid && stack.depth == 8);

	memset(&stack, 0, sizeof(stack));
	for (unsigned char id = 1; id <= 8; id++)
		bind(&stack, id);
	unbind(&stack, 99);
	assert(stack.invalid && stack.depth == 8);
	unbind(&stack, 8);
	assert(stack.invalid && stack.depth == 8);

	memset(&stack, 0, sizeof(stack));
	bind(&stack, 1);
	assert(!stack.invalid && stack.depth == 1);

	struct python_context_run_stack contexts = {};
	struct python_current_task previous = {.task_id = 100, .source = 1};
	for (int i = 0; i < MAX_CONTEXT_RUN_DEPTH; i++) {
		previous.task_id = 100 + i;
		assert(python_context_stack_push(&contexts, &previous) == 1);
	}
	assert(python_context_stack_push(&contexts, NULL) == 0);
	assert(contexts.no_op_depth == 1);
	struct python_context_run_frame frame = {};
	assert(python_context_stack_pop(&contexts, &frame) == 0);
	for (int i = MAX_CONTEXT_RUN_DEPTH - 1; i >= 0; i--) {
		assert(python_context_stack_pop(&contexts, &frame) == 1);
		assert(frame.had_previous && frame.previous.task_id == 100 + i);
	}
	assert(python_context_stack_push(&contexts, &previous) == 1);
	assert(python_context_stack_pop(&contexts, &frame) == 1);
	assert(python_context_stack_push(&contexts, NULL) == 1);
	assert(python_context_stack_pop(&contexts, &frame) == 1);
	assert(!frame.had_previous && !frame.previous.task_id);
	assert(python_context_stack_pop(&contexts, &frame) < 0);
	puts("python async tool/context state boundary checks passed");
	return 0;
}
