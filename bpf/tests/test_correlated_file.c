/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Exercise the actual producer helper with deterministic map/flush races. */
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <linux/types.h>
#include <sys/types.h>
#include "process_ext/types.h"
typedef __u64 u64;
typedef __u32 u32;
#define __noinline __attribute__((noinline))
#define BPF_EXIST 2
#define BPF_NOEXIST 1
static int correlated_file_agg_map, correlated_file_value_scratch, agg_overflow_count;
static struct correlated_file_value published, scratch, drained;
static bool present, flush_during_update, fail_insert;
static u64 overflow;
static void *bpf_map_lookup_elem(void *map, const void *key)
{
	(void)key;
	if (map == &correlated_file_value_scratch) return &scratch;
	if (map == &agg_overflow_count) return &overflow;
	return present ? &published : NULL;
}
static int bpf_probe_read_kernel(void *dst, unsigned size, const void *src)
{ memcpy(dst, src, size); return 0; }
static int bpf_get_current_comm(void *dst, unsigned size)
{ (void)size; strcpy(dst, "python3"); return 0; }
static int bpf_map_update_elem(void *map, const void *key, const void *value, u64 flags)
{
	(void)map; (void)key;
	if (flush_during_update && flags == BPF_EXIST) {
		drained = published; present = false; flush_during_update = false;
	}
	if (flags == BPF_EXIST && !present) return -2;
	if (flags == BPF_NOEXIST && (present || fail_insert)) return -7;
	published = *(const struct correlated_file_value *)value;
	present = true;
	return 0;
}
#include "process_ext/bpf_correlated_file.h"
int main(void)
{
	struct correlated_file_key key = {.pid = 1, .tid = 2};
	update_correlated_file_agg_map(&key, 10, 100, 110);
	assert(published.count == 1 && published.timed_count == 1);
	assert(published.first_ts == 100 && published.last_ts == 110);
	assert(published.syscall_time_sum_ns == 10 && published.max_syscall_duration_ns == 10);
	update_correlated_file_agg_map(&key, 20, 210, 230);
	assert(published.count == 2 && published.total_bytes == 30);
	assert(published.last_ts - published.first_ts == 130);
	assert(published.syscall_time_sum_ns == 30 && published.max_syscall_duration_ns == 20);
	flush_during_update = true;
	update_correlated_file_agg_map(&key, 0, 300, 305); /* zero/error return still timed */
	assert(drained.count == 2 && drained.syscall_time_sum_ns == 30);
	assert(published.count == 1 && published.total_bytes == 0);
	assert(published.first_ts == 300 && published.last_ts == 305);
	assert(published.syscall_time_sum_ns == 5 && published.max_syscall_duration_ns == 5);
	assert(overflow == 0);
	update_correlated_file_agg_map(&key, 0, 0, 400);
	assert(published.count == 2 && published.timed_count == 1);
	assert(published.syscall_time_sum_ns == 5); /* missing entry not fabricated */
	update_correlated_file_agg_map(&key, 0, 500, 500);
	assert(published.count == 3 && published.timed_count == 1);
	present = false; fail_insert = true;
	update_correlated_file_agg_map(&key, 1, 600, 610);
	assert(overflow == 1);
	puts("correlated timing/update/flush race checks passed");
	return 0;
}
