/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#ifndef __PROCESS_EXT_BPF_CORRELATED_FILE_H
#define __PROCESS_EXT_BPF_CORRELATED_FILE_H

static __always_inline void correlated_file_add(
	struct correlated_file_value *v, u64 bytes, u64 start, u64 end)
{
	if (!v->count || start < v->first_ts)
		v->first_ts = start;
	if (end > v->last_ts)
		v->last_ts = end;
	v->count++;
	v->total_bytes += bytes;
	if (start && end > start) {
		u64 duration = end - start;
		v->timed_count++;
		v->syscall_time_sum_ns += duration;
		if (duration > v->max_syscall_duration_ns)
			v->max_syscall_duration_ns = duration;
	}
}

/* One writer per key: the key includes host TID and this runs synchronously
 * at syscall return. Never mutate a published value in place. HASH replacement
 * and userspace lookup-and-delete-batch serialize on the kernel bucket lock.
 * If a flush consumed the old value, EXIST fails: publish ONLY this new call,
 * never resurrect the already exported counters. No spinning or new syscall
 * probes are needed. This assumption must be revisited before removing TID
 * from the key or adding another writer for the same key. */
static __noinline void update_correlated_file_agg_map(
	struct correlated_file_key *key, u64 bytes, u64 start, u64 end)
{
	u32 zero = 0;
	struct correlated_file_value *next =
		bpf_map_lookup_elem(&correlated_file_value_scratch, &zero);
	if (!next)
		return;
	struct correlated_file_value *old = bpf_map_lookup_elem(&correlated_file_agg_map, key);
	long rc;
	if (old) {
		if (bpf_probe_read_kernel(next, sizeof(*next), old) < 0)
			goto dropped;
		correlated_file_add(next, bytes, start, end);
		rc = bpf_map_update_elem(&correlated_file_agg_map, key, next, BPF_EXIST);
		if (!rc)
			return;
		if (rc != -2) /* ENOENT: the consumer drained this key */
			goto dropped;
	}
	__builtin_memset(next, 0, sizeof(*next));
	correlated_file_add(next, bytes, start, end);
	bpf_get_current_comm(next->comm, sizeof(next->comm));
	if (!bpf_map_update_elem(&correlated_file_agg_map, key, next, BPF_NOEXIST))
		return;
dropped:
	;
	u64 *overflow = bpf_map_lookup_elem(&agg_overflow_count, &zero);
	if (overflow)
		__sync_fetch_and_add(overflow, 1);
}

#endif
