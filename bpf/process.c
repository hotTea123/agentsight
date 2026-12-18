// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2020 Facebook */
#include "process_output.h"
#include "process_core.h"
#include <poll.h>
#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <sys/sysmacros.h>
#include <sys/resource.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include "process.h"
#include "process.skel.h"
#include "process_utils.h"
#include "process_filter.h"
#include "container_info.h"
#include "process_ext/map_flush.h"
#include "process_ext/userspace.h"
#include "process_ext/python_async_userspace.h"

#define MAX_COMMAND_LIST 256
#define MAX_SEED_PIDS 4096
#define FILE_DEDUP_WINDOW_NS 60000000000ULL  // 60 seconds in nanoseconds
#define MAX_FILE_HASHES 1024

// Rate limiting per second
#define MAX_PID_LIMITS 256
#define MAX_DISTINCT_FILES_PER_SEC 30
#define POLL_TIMEOUT_MS 1000
#define FLUSH_INTERVAL_S 5

struct per_second_limit {
    pid_t pid;
    uint64_t current_second;
    uint32_t distinct_file_count;
    bool should_warn_next;
};

struct seed_pid {
	pid_t pid;
	pid_t ppid;
};

// Simple hash table for FILE_OPEN deduplication
struct file_hash_entry {
    uint64_t hash;
    uint64_t timestamp_ns;
    uint32_t count;
    pid_t pid;
    char comm[TASK_COMM_LEN];
    char filepath[MAX_FILE_PATH_LEN];
    int flags;
};

static struct file_hash_entry file_hashes[MAX_FILE_HASHES];
static int hash_count = 0;

static struct per_second_limit pid_limits[MAX_PID_LIMITS];
static int pid_limit_count = 0;

static struct env {
	bool verbose;
	long min_duration_ms;
	char *command_list[MAX_COMMAND_LIST];
	int command_count;
	struct seed_pid seed_pids[MAX_SEED_PIDS];
	int seed_count;
	enum filter_mode filter_mode;
	pid_t pid;
	pid_t session_id;
	bool trace_fs;
	bool trace_net;
	bool trace_signals;
	bool trace_mem;
	bool trace_cow;
	unsigned heartbeat_seconds;
	bool trace_python_async_context;
	uint64_t enhancement_event_mask;
	char python_marker_library[PATH_MAX];
	char python_asyncio_path[PATH_MAX];
	char python_runtime_path[PATH_MAX];
	unsigned long long python_task_step_offset;
	unsigned long long python_task_init_offset;
	unsigned long long python_context_copy_offset;
	unsigned long long python_context_run_offset;
	unsigned python_symbol_mask;
	bool marker_switches;
	bool marker_resource;
	char cgroup_filter_path[256];
	bool cgroup_filter_enabled;
	bool cgroup_filter_children;
	pid_t pidns_pid;
	uint64_t pidns_dev;
	uint64_t pidns_ino;
} env = {
	.verbose = false,
	.min_duration_ms = 0,
	.command_count = 0,
	.seed_count = 0,
	.filter_mode = FILTER_MODE_PROC,
	.pid = 0,
	.session_id = 0,
};

/* Global PID tracker for userspace filtering */
static struct pid_tracker pid_tracker;
static int g_agg_map_fd = -1;
static int g_correlated_file_agg_map_fd = -1;
static int g_tracked_pids_fd = -1;
static int g_tracked_cgroups_fd = -1;
static int g_overflow_fd = -1;
static int g_exit_mem_fd = -1;
static int g_file_open_dropped_fd = -1;
static int g_file_open_prog_fd = -1;
static int g_enhancement_dropped_fd = -1;
static uint64_t g_file_open_drops_reported;
static uint64_t g_enhancement_drops_reported;
static long page_size_kb;

#ifndef AGENTSIGHT_LIBRARY
const char *argp_program_version = "process-tracer 1.0";
const char *argp_program_bug_address = "<bpf@vger.kernel.org>";
const char argp_program_doc[] =
	"BPF process tracer with 3-level filtering.\n"
	"\n"
	"It traces process start and exits with configurable filtering levels.\n"
	"Shows associated information (filename, process duration, PID and PPID, etc).\n"
	"\n"
	"USAGE: ./process [-d <min-duration-ms>] [-c <command1,command2,...>] [-p <pid>] [--session <sid>] [-m <mode>] [-v]\n"
	"       [--trace-fs] [--trace-net] [--trace-signals] [--trace-mem] [--trace-cow] [--trace-all]\n"
	"       [--cgroup-filter <path>] [--cgroup-filter-children] [--seed-pid <pid:ppid>]\n"
	"\n"
	"FILTER MODES:\n"
	"  0 (all):    Trace all processes and all read/write operations\n"
	"  1 (proc):   Trace all processes but only read/write for tracked PIDs\n"
	"  2 (filter): Only trace processes matching filters and their read/write\n"
	"\n"
	"EXAMPLES:\n"
	"  ./process -m 0                   # Trace everything\n"
	"  ./process -m 1                   # Trace all processes, selective read/write\n"
	"  ./process -c \"claude,python\"    # Trace only claude/python processes\n"
	"  ./process -c \"ssh\" -d 1000     # Trace ssh processes lasting > 1 second\n"
	"  ./process -p 1234                # Trace only PID 1234\n"
	"  ./process --session 1234         # Trace processes in session 1234\n";

#define SESSION_KEY 1001

enum {
	OPT_TRACE_FS = 256,
	OPT_TRACE_NET,
	OPT_TRACE_SIGNALS,
	OPT_TRACE_MEM,
	OPT_TRACE_COW,
	OPT_TRACE_ALL,
	OPT_CGROUP_FILTER,
	OPT_CGROUP_FILTER_CHILDREN,
	OPT_SEED_PID,
	OPT_HEARTBEAT,
	OPT_PIDNS_OF,
};

static const struct argp_option opts[] = {
	{ "verbose", 'v', NULL, 0, "Verbose debug output" },
	{ "duration", 'd', "DURATION-MS", 0, "Minimum process duration (ms) to report" },
	{ "commands", 'c', "COMMAND-LIST", 0, "Comma-separated list of commands to trace (e.g., \"claude,python\")" },
	{ "pid", 'p', "PID", 0, "Trace this PID only" },
	{ "session", SESSION_KEY, "SID", 0, "Trace this process session only" },
	{ "mode", 'm', "FILTER-MODE", 0, "Filter mode: 0=all, 1=proc, 2=filter (default=1)" },
	{ "all", 'a', NULL, 0, "Deprecated: use -m 0 instead" },
	{ "trace-fs", OPT_TRACE_FS, NULL, 0, "Trace filesystem mutations (delete, rename, mkdir, write, truncate, chdir)" },
	{ "trace-net", OPT_TRACE_NET, NULL, 0, "Trace network operations (bind, listen, connect)" },
	{ "trace-signals", OPT_TRACE_SIGNALS, NULL, 0, "Trace process coordination (setpgid, setsid, kill, fork)" },
	{ "trace-mem", OPT_TRACE_MEM, NULL, 0, "Trace shared memory mappings (mmap MAP_SHARED)" },
	{ "trace-cow", OPT_TRACE_COW, NULL, 0, "Trace CoW page faults (kprobe/do_wp_page, high overhead)" },
	{ "trace-all", OPT_TRACE_ALL, NULL, 0, "Enable all tracing except --trace-cow" },
	{ "cgroup-filter", OPT_CGROUP_FILTER, "PATH", 0, "Hard filter by cgroup v2 path" },
	{ "cgroup-filter-children", OPT_CGROUP_FILTER_CHILDREN, NULL, 0, "Include descendants of --cgroup-filter path" },
	{ "seed-pid", OPT_SEED_PID, "PID[:PPID]", 0, "Seed an existing tracked PID supplied by the collector" },
	{ "heartbeat", OPT_HEARTBEAT, "SECONDS", 0, "Print start and periodic alive records" },
	{ "pidns-of", OPT_PIDNS_OF, "PID", 0, "Hard filter to the PID namespace of /proc/PID and namespaces nested in it" },
	{},
};

static bool parse_seed_pid_arg(const char *arg, struct seed_pid *seed)
{
	char *end = NULL;
	char *ppid_start = NULL;
	long pid;
	long ppid = 0;

	errno = 0;
	pid = strtol(arg, &end, 10);
	if (errno || pid <= 0)
		return false;

	if (*end == ':') {
		ppid_start = end + 1;
		errno = 0;
		ppid = strtol(ppid_start, &end, 10);
		if (errno || end == ppid_start || ppid < 0)
			return false;
	}
	if (*end != '\0')
		return false;

	seed->pid = (pid_t)pid;
	seed->ppid = (pid_t)ppid;
	return true;
}

static error_t parse_arg(int key, char *arg, struct argp_state *state)
{
	char *token;
	char *saveptr;
	
	switch (key) {
	case 'v':
		env.verbose = true;
		break;
	case 'd':
		errno = 0;
		env.min_duration_ms = strtol(arg, NULL, 10);
		if (errno || env.min_duration_ms <= 0) {
			as_output_diagnostic("Invalid duration: %s\n", arg);
			argp_usage(state);
		}
		break;
	case 'p':
		errno = 0;
		env.pid = (pid_t)strtol(arg, NULL, 10);
		if (errno || env.pid <= 0) {
			as_output_diagnostic("Invalid PID: %s\n", arg);
			argp_usage(state);
		}
		env.filter_mode = FILTER_MODE_FILTER;
		break;
	case SESSION_KEY:
		errno = 0;
		env.session_id = (pid_t)strtol(arg, NULL, 10);
		if (errno || env.session_id <= 0) {
			as_output_diagnostic("Invalid session id: %s\n", arg);
			argp_usage(state);
		}
		env.filter_mode = FILTER_MODE_FILTER;
		break;
	case 'a':
		env.filter_mode = FILTER_MODE_ALL;
		break;
	case 'm':
		errno = 0;
		int mode = strtol(arg, NULL, 10);
		if (errno || mode < 0 || mode > 2) {
			as_output_diagnostic("Invalid filter mode: %s (must be 0, 1, or 2)\n", arg);
			argp_usage(state);
		}
		env.filter_mode = (enum filter_mode)mode;
		break;
	case 'c':
		env.filter_mode = FILTER_MODE_FILTER;
		/* Parse comma-separated command list */
		char *arg_copy = strdup(arg);
		if (!arg_copy) {
			as_output_diagnostic("Memory allocation failed\n");
			return ARGP_ERR_UNKNOWN;
		}
		
		token = strtok_r(arg_copy, ",", &saveptr);
		while (token && env.command_count < MAX_COMMAND_LIST) {
			/* Remove leading/trailing whitespace */
			while (*token == ' ' || *token == '\t') token++;
			char *end = token + strlen(token) - 1;
			while (end > token && (*end == ' ' || *end == '\t')) end--;
			*(end + 1) = '\0';
			
			if (strlen(token) > 0) {
				env.command_list[env.command_count] = strdup(token);
				if (!env.command_list[env.command_count]) {
					as_output_diagnostic("Memory allocation failed\n");
					free(arg_copy);
					return ARGP_ERR_UNKNOWN;
				}
				env.command_count++;
			}
			token = strtok_r(NULL, ",", &saveptr);
		}
		free(arg_copy);
		break;
	case OPT_TRACE_FS:
		env.trace_fs = true;
		break;
	case OPT_TRACE_NET:
		env.trace_net = true;
		break;
	case OPT_TRACE_SIGNALS:
		env.trace_signals = true;
		break;
	case OPT_TRACE_MEM:
		env.trace_mem = true;
		break;
	case OPT_TRACE_COW:
		env.trace_cow = true;
		break;
	case OPT_TRACE_ALL:
		env.trace_fs = true;
		env.trace_net = true;
		env.trace_signals = true;
		env.trace_mem = true;
		break;
	case OPT_CGROUP_FILTER:
		strncpy(env.cgroup_filter_path, arg, sizeof(env.cgroup_filter_path) - 1);
		env.cgroup_filter_path[sizeof(env.cgroup_filter_path) - 1] = '\0';
		env.cgroup_filter_enabled = true;
		break;
	case OPT_CGROUP_FILTER_CHILDREN:
		env.cgroup_filter_children = true;
		break;
	case OPT_SEED_PID:
		if (env.seed_count >= MAX_SEED_PIDS) {
			as_output_diagnostic("Too many --seed-pid entries (max %d)\n", MAX_SEED_PIDS);
			argp_usage(state);
		}
		if (!parse_seed_pid_arg(arg, &env.seed_pids[env.seed_count])) {
			as_output_diagnostic("Invalid seed pid: %s\n", arg);
			argp_usage(state);
		}
		env.seed_count++;
		break;
	case OPT_HEARTBEAT: {
		char *end = NULL;
		unsigned long seconds;
		errno = 0;
		seconds = strtoul(arg, &end, 10);
		if (errno || !end || *end || seconds == 0 || seconds > 86400) {
			as_output_diagnostic("Invalid heartbeat interval: %s\n", arg);
			argp_usage(state);
		}
		env.heartbeat_seconds = (unsigned)seconds;
		break;
	}
	case OPT_PIDNS_OF: {
		char *end = NULL;
		errno = 0;
		long pid = strtol(arg, &end, 10);
		if (errno || !end || *end || pid <= 0 || pid > INT_MAX)
			argp_error(state, "Invalid PID namespace target: %s", arg);
		env.pidns_pid = (pid_t)pid;
		break;
	}
	case ARGP_KEY_ARG:
		argp_usage(state);
		break;
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static const struct argp argp = {
	.options = opts,
	.parser = parse_arg,
	.doc = argp_program_doc,
};

#endif /* !AGENTSIGHT_LIBRARY */

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	if (level == LIBBPF_DEBUG && !env.verbose)
		return 0;
	char message[2048];
	vsnprintf(message, sizeof(message), format, args);
	return as_output_diagnostic("%s", message);
}

static volatile sig_atomic_t exiting = false;

static bool process_in_target_session(pid_t pid)
{
	if (env.session_id <= 0)
		return false;
	return getsid(pid) == env.session_id;
}

static bool should_track_event_process(struct pid_tracker *tracker,
				       const char *comm,
				       pid_t pid,
				       pid_t ppid)
{
	if (process_in_target_session(pid))
		return true;
	if (env.session_id > 0)
		return false;
	return should_track_process(tracker, comm, pid, ppid);
}

static void add_tracked_pid_to_bpf(pid_t pid)
{
	if (g_tracked_pids_fd < 0 || pid <= 0)
		return;
	uint32_t bpf_pid = (uint32_t)pid;
	uint8_t present = 1;
	bpf_map_update_elem(g_tracked_pids_fd, &bpf_pid, &present, BPF_ANY);
}

static void remove_tracked_pid_from_bpf(pid_t pid)
{
	if (g_tracked_pids_fd < 0 || pid <= 0)
		return;
	uint32_t bpf_pid = (uint32_t)pid;
	bpf_map_delete_elem(g_tracked_pids_fd, &bpf_pid);
}

static void json_escape_field(const char *src, char *dst, size_t dst_size)
{
	json_escape(src ? src : "", dst, dst_size);
}

static bool can_trace_resolved_opens(void)
{
	struct btf *btf = btf__load_vmlinux_btf();
	bool has_hook = btf && btf__find_by_name_kind(btf,
		"security_file_open", BTF_KIND_FUNC) >= 0;
	btf__free(btf);
	/* libbpf_probe_bpf_helper deliberately returns -EOPNOTSUPP for tracing
	 * programs. Load the real fexit program to test bpf_d_path instead. */
	return has_hook;
}

static bool has_btf_func(const struct btf *btf, const char *name)
{
	return btf && btf__find_by_name_kind(btf, name, BTF_KIND_FUNC) >= 0;
}

static bool can_trace_actual_files(uint64_t selected)
{
	struct btf *btf = btf__load_vmlinux_btf();
	bool available = btf != NULL;
	if (available && (selected & (AS_SELECT_READ | AS_SELECT_WRITE | AS_SELECT_TRUNCATE)))
		available = has_btf_func(btf, "security_file_open") &&
			has_btf_func(btf, "security_file_free") && has_btf_func(btf, "__fdget");
	if (available && (selected & AS_SELECT_READ))
		available = has_btf_func(btf, "vfs_read") && has_btf_func(btf, "vfs_readv");
	if (available && (selected & AS_SELECT_WRITE))
		available = has_btf_func(btf, "vfs_write") && has_btf_func(btf, "vfs_writev");
	btf__free(btf);
	return available;
}

static void report_file_open_drops(void)
{
	uint32_t zero = 0;
	int ncpus = libbpf_num_possible_cpus();
	if (g_file_open_dropped_fd < 0 || ncpus <= 0)
		return;
	uint64_t *counts = calloc(ncpus, sizeof(*counts));
	if (!counts)
		return;
	if (!bpf_map_lookup_elem(g_file_open_dropped_fd, &zero, counts)) {
		uint64_t total = 0;
		for (int i = 0; i < ncpus; i++)
			total += counts[i];
		if (g_file_open_prog_fd >= 0) {
			struct bpf_prog_info info = {};
			uint32_t info_len = sizeof(info);
			if (!bpf_prog_get_info_by_fd(g_file_open_prog_fd, &info, &info_len))
				total += info.recursion_misses;
		}
		if (total > g_file_open_drops_reported) {
			struct timespec now = {};
			clock_gettime(CLOCK_BOOTTIME, &now);
			uint64_t timestamp_ns = (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;
			as_output_printf("{\"timestamp\":%llu,\"event\":\"%s\","
			       "\"pid\":0,\"comm\":\"process\",\"count\":%llu}\n",
				(unsigned long long)timestamp_ns,
				env.trace_python_async_context ? "ENHANCEMENT_RING_LOST" : "FILE_OPEN_LOST",
				(unsigned long long)(total - g_file_open_drops_reported));
			as_output_flush();
			g_file_open_drops_reported = total;
		}
	}
	free(counts);
}

static void report_enhancement_drops(void)
{
	uint32_t zero = 0;
	int ncpus = libbpf_num_possible_cpus();
	if (g_enhancement_dropped_fd < 0 || ncpus <= 0)
		return;
	uint64_t *counts = calloc(ncpus, sizeof(*counts));
	if (!counts)
		return;
	if (!bpf_map_lookup_elem(g_enhancement_dropped_fd, &zero, counts)) {
		uint64_t total = 0;
		for (int i = 0; i < ncpus; i++)
			total += counts[i];
		if (total > g_enhancement_drops_reported) {
			as_output_printf("{\"timestamp\":0,\"event\":\"ENHANCEMENT_DROPPED\","
			       "\"pid\":0,\"comm\":\"process\",\"count\":%llu}\n",
				(unsigned long long)(total - g_enhancement_drops_reported));
			as_output_flush();
			g_enhancement_drops_reported = total;
		}
	}
	free(counts);
}

#define SET_AUTOLOAD(name, enabled) bpf_program__set_autoload(skel->progs.name, enabled)

static void configure_optional_programs(struct process_bpf *skel)
{
	bool enhanced = env.trace_python_async_context;
	uint64_t selected = env.enhancement_event_mask;
	bool enhanced_open = enhanced &&
		(selected & (AS_SELECT_OPEN | AS_SELECT_WRITE | AS_SELECT_READ | AS_SELECT_TRUNCATE));
	bool deletion = env.trace_fs && (!enhanced || (selected & (AS_SELECT_DELETE | AS_SELECT_RMDIR)));
	bool renaming = env.trace_fs && (!enhanced || (selected & AS_SELECT_RENAME));
	bool mkdirs = env.trace_fs && (!enhanced || (selected & AS_SELECT_MKDIR));
	bool truncation = env.trace_fs && (!enhanced || (selected & AS_SELECT_TRUNCATE));
	bool writing = env.trace_fs && (!enhanced || (selected & AS_SELECT_WRITE));
	bool reading = enhanced && (selected & AS_SELECT_READ);
	bool exec = enhanced && (selected & AS_SELECT_EXEC);
	SET_AUTOLOAD(execve_enter, exec);
	SET_AUTOLOAD(execve_exit, exec);
	SET_AUTOLOAD(execveat_enter, exec);
	SET_AUTOLOAD(execveat_exit, exec);
#if defined(__aarch64__)
	/* arm64 exposes the *at variants, but not these legacy tracepoints. */
	SET_AUTOLOAD(trace_open, false);
	SET_AUTOLOAD(trace_open_exit, false);
	SET_AUTOLOAD(trace_unlink, false);
	SET_AUTOLOAD(trace_rename, false);
	SET_AUTOLOAD(trace_rename_exit, false);
	SET_AUTOLOAD(trace_mkdir, false);
	SET_AUTOLOAD(trace_unlink_exit, false);
	SET_AUTOLOAD(trace_mkdir_exit, false);
	SET_AUTOLOAD(trace_rmdir, false);
	SET_AUTOLOAD(trace_rmdir_exit, false);
#else
	SET_AUTOLOAD(trace_open_exit, enhanced_open);
	SET_AUTOLOAD(trace_unlink, deletion);
	SET_AUTOLOAD(trace_unlink_exit, enhanced && deletion);
	SET_AUTOLOAD(trace_rename, renaming);
	SET_AUTOLOAD(trace_rename_exit, renaming);
	SET_AUTOLOAD(trace_mkdir, mkdirs);
	SET_AUTOLOAD(trace_mkdir_exit, enhanced && mkdirs);
	SET_AUTOLOAD(trace_rmdir, enhanced && (selected & AS_SELECT_RMDIR));
	SET_AUTOLOAD(trace_rmdir_exit, enhanced && (selected & AS_SELECT_RMDIR));
#endif
	SET_AUTOLOAD(trace_openat_exit, enhanced_open);
	SET_AUTOLOAD(trace_openat2_enter, enhanced_open);
	SET_AUTOLOAD(trace_openat2_exit, enhanced_open);
	SET_AUTOLOAD(trace_unlinkat, deletion);
	SET_AUTOLOAD(trace_unlinkat_exit, enhanced && deletion);
	SET_AUTOLOAD(trace_renameat2, renaming);
	SET_AUTOLOAD(trace_renameat, renaming);
	SET_AUTOLOAD(trace_renameat_exit, renaming);
	SET_AUTOLOAD(trace_renameat2_exit, renaming);
	SET_AUTOLOAD(trace_mkdirat, mkdirs);
	SET_AUTOLOAD(trace_mkdirat_exit, enhanced && mkdirs);
	SET_AUTOLOAD(trace_ftruncate, truncation);
	SET_AUTOLOAD(trace_ftruncate_exit, enhanced && truncation);
	SET_AUTOLOAD(trace_truncate, enhanced && truncation);
	SET_AUTOLOAD(trace_truncate_exit, enhanced && truncation);
	SET_AUTOLOAD(trace_chdir, env.trace_fs && !enhanced);
	SET_AUTOLOAD(trace_write_enter, writing);
	SET_AUTOLOAD(trace_write_exit, writing);
	SET_AUTOLOAD(trace_pwrite64_enter, writing);
	SET_AUTOLOAD(trace_pwrite64_exit, writing);
	SET_AUTOLOAD(trace_writev_enter, writing);
	SET_AUTOLOAD(trace_writev_exit, writing);
	SET_AUTOLOAD(trace_read_enter, reading);
	SET_AUTOLOAD(trace_read_exit, reading);
	SET_AUTOLOAD(trace_pread64_enter, reading);
	SET_AUTOLOAD(trace_pread64_exit, reading);
	SET_AUTOLOAD(trace_readv_enter, reading);
	SET_AUTOLOAD(trace_readv_exit, reading);
	SET_AUTOLOAD(span_read_file, enhanced && reading);
	SET_AUTOLOAD(span_readv_file, enhanced && reading);
	SET_AUTOLOAD(span_write_file, enhanced && writing);
	SET_AUTOLOAD(span_writev_file, enhanced && writing);
	SET_AUTOLOAD(span_open_inst,
		enhanced && (selected & (AS_SELECT_READ | AS_SELECT_WRITE | AS_SELECT_TRUNCATE)));
	SET_AUTOLOAD(span_free_inst,
		enhanced && (selected & (AS_SELECT_READ | AS_SELECT_WRITE | AS_SELECT_TRUNCATE)));
	SET_AUTOLOAD(span_fdget,
		enhanced && (selected & (AS_SELECT_READ | AS_SELECT_WRITE | AS_SELECT_TRUNCATE)));

	SET_AUTOLOAD(trace_bind, env.trace_net);
	SET_AUTOLOAD(trace_listen, false);
	SET_AUTOLOAD(trace_inet_listen_enter, env.trace_net);
	SET_AUTOLOAD(trace_inet_listen_exit, env.trace_net);
	SET_AUTOLOAD(trace_connect, env.trace_net);
	struct btf *btf = env.trace_net ? btf__load_vmlinux_btf() : NULL;
	bool bind4_sk = has_btf_func(btf, "inet_bind_sk");
	bool bind6_sk = has_btf_func(btf, "inet6_bind_sk");
	SET_AUTOLOAD(trace_datagram_bind4_sk, env.trace_net && bind4_sk);
	SET_AUTOLOAD(trace_datagram_bind6_sk, env.trace_net && bind6_sk);
	SET_AUTOLOAD(trace_datagram_bind4, env.trace_net && !bind4_sk && has_btf_func(btf, "inet_bind"));
	SET_AUTOLOAD(trace_datagram_bind6, env.trace_net && !bind6_sk && has_btf_func(btf, "inet6_bind"));
	SET_AUTOLOAD(trace_accept_peer, env.trace_net && has_btf_func(btf, "inet_csk_accept"));
	btf__free(btf);

	SET_AUTOLOAD(trace_setpgid, env.trace_signals);
	SET_AUTOLOAD(trace_setsid, env.trace_signals);
	SET_AUTOLOAD(trace_kill, env.trace_signals);
	SET_AUTOLOAD(trace_fork, env.trace_signals || env.trace_python_async_context);

	SET_AUTOLOAD(trace_mmap, env.trace_mem);
	SET_AUTOLOAD(trace_cow_fault, env.trace_cow);

	bool runtime_probes = env.trace_python_async_context && !env.marker_switches;
	SET_AUTOLOAD(python_tool_resource, env.marker_resource);
	SET_AUTOLOAD(python_tool_context_switch, env.marker_switches);
	SET_AUTOLOAD(python_task_step_enter, runtime_probes);
	SET_AUTOLOAD(python_task_step_exit, runtime_probes);
	SET_AUTOLOAD(python_task_init_enter, runtime_probes);
	SET_AUTOLOAD(python_copy_context_enter, runtime_probes);
	SET_AUTOLOAD(python_copy_context_exit, runtime_probes);
	SET_AUTOLOAD(python_context_run_enter, runtime_probes);
	SET_AUTOLOAD(python_context_run_exit, runtime_probes);
	SET_AUTOLOAD(python_tool_context_bind, env.trace_python_async_context);
	SET_AUTOLOAD(python_tool_context_unbind, env.trace_python_async_context);
	if (env.trace_python_async_context) {
		bpf_program__set_autoattach(skel->progs.python_tool_resource, false);
		bpf_program__set_autoattach(skel->progs.python_tool_context_switch, false);
		bpf_program__set_autoattach(skel->progs.python_task_step_enter, false);
		bpf_program__set_autoattach(skel->progs.python_task_step_exit, false);
		bpf_program__set_autoattach(skel->progs.python_task_init_enter, false);
		bpf_program__set_autoattach(skel->progs.python_copy_context_enter, false);
		bpf_program__set_autoattach(skel->progs.python_copy_context_exit, false);
		bpf_program__set_autoattach(skel->progs.python_context_run_enter, false);
		bpf_program__set_autoattach(skel->progs.python_context_run_exit, false);
		bpf_program__set_autoattach(skel->progs.python_tool_context_bind, false);
		bpf_program__set_autoattach(skel->progs.python_tool_context_unbind, false);
	}
}

#undef SET_AUTOLOAD

static void configure_process_skel(struct process_bpf *skel, bool resolved_opens,
				   bool need_pid_filter, bool need_cgroup_filter,
				   uint64_t cgroup_filter_id)
{
	configure_optional_programs(skel);
	bool open_needed = !env.trace_python_async_context ||
		(env.enhancement_event_mask & (AS_SELECT_OPEN | AS_SELECT_READ | AS_SELECT_WRITE | AS_SELECT_TRUNCATE));
	if (env.trace_python_async_context)
		bpf_program__set_autoload(skel->progs.bash_readline, false);
	bpf_program__set_autoload(skel->progs.trace_file_open_exit, resolved_opens);
	bpf_program__set_autoload(skel->progs.trace_openat, !resolved_opens && open_needed);
#if !defined(__aarch64__)
	bpf_program__set_autoload(skel->progs.trace_open, !resolved_opens && open_needed);
#endif
	skel->rodata->min_duration_ns = env.min_duration_ms * 1000000ULL;
	skel->rodata->trace_fs_mutations = env.trace_fs;
	skel->rodata->trace_network = env.trace_net;
	skel->rodata->trace_signals = env.trace_signals;
	skel->rodata->trace_memory = env.trace_mem;
	skel->rodata->trace_cow = env.trace_cow;
	skel->rodata->filter_pids = need_pid_filter;
	skel->rodata->filter_cgroup = need_cgroup_filter;
	skel->rodata->filter_cgroup_children = env.cgroup_filter_children;
	skel->rodata->target_cgroup_id = cgroup_filter_id;
	skel->rodata->target_pidns_dev = env.pidns_dev;
	skel->rodata->target_pidns_ino = env.pidns_ino;
	skel->rodata->trace_python_async_context = env.trace_python_async_context;
	skel->rodata->marker_switches = env.marker_switches;
	skel->rodata->python_target_pid = env.pid > 0 ? env.pid : 0;
	skel->rodata->enhancement_event_mask = env.enhancement_event_mask;
}

static int attach_python_async_uprobes(struct process_bpf *skel)
{
	pid_t attach_pid = env.pid > 0 ? env.pid : -1;
	long link_error;

#define ATTACH_PYTHON_UPROBE(link_name, program_name, is_return, path, offset, bit, symbol) do { \
		LIBBPF_OPTS(bpf_uprobe_opts, opts, .retprobe = is_return, \
			.func_name = (env.python_symbol_mask & (bit)) ? symbol : NULL); \
		skel->links.link_name = bpf_program__attach_uprobe_opts( \
			skel->progs.program_name, attach_pid, path, \
			(env.python_symbol_mask & (bit)) ? 0 : offset, &opts); \
		link_error = libbpf_get_error(skel->links.link_name); \
		if (link_error) { \
			skel->links.link_name = NULL; \
			as_output_diagnostic("Failed to attach %s at %s+0x%llx: %s\n", \
				#program_name, path, (unsigned long long)offset, strerror(-link_error)); \
			return (int)link_error; \
		} \
	} while (0)

	if (!env.marker_switches) {
		ATTACH_PYTHON_UPROBE(
			python_task_step_enter, python_task_step_enter, false,
			env.python_asyncio_path, env.python_task_step_offset, 1, "task_step_impl");
		ATTACH_PYTHON_UPROBE(
			python_task_step_exit, python_task_step_exit, true,
			env.python_asyncio_path, env.python_task_step_offset, 1, "task_step_impl");
		ATTACH_PYTHON_UPROBE(
			python_task_init_enter, python_task_init_enter, false,
			env.python_asyncio_path, env.python_task_init_offset, 2, "_asyncio_Task___init__");
		ATTACH_PYTHON_UPROBE(
			python_copy_context_enter, python_copy_context_enter, false,
			env.python_runtime_path, env.python_context_copy_offset, 4, "PyContext_CopyCurrent");
		ATTACH_PYTHON_UPROBE(
			python_copy_context_exit, python_copy_context_exit, true,
			env.python_runtime_path, env.python_context_copy_offset, 4, "PyContext_CopyCurrent");
		ATTACH_PYTHON_UPROBE(
			python_context_run_enter, python_context_run_enter, false,
			env.python_runtime_path, env.python_context_run_offset, 8, "context_run");
		ATTACH_PYTHON_UPROBE(
			python_context_run_exit, python_context_run_exit, true,
			env.python_runtime_path, env.python_context_run_offset, 8, "context_run");
	}

#undef ATTACH_PYTHON_UPROBE

#define ATTACH_MARKER_UPROBE(program_name, symbol_name, required) do { \
		LIBBPF_OPTS(bpf_uprobe_opts, marker_opts, \
			.func_name = symbol_name, .retprobe = false); \
		skel->links.program_name = bpf_program__attach_uprobe_opts( \
			skel->progs.program_name, attach_pid, env.python_marker_library, 0, \
			&marker_opts); \
		link_error = libbpf_get_error(skel->links.program_name); \
		if (link_error) { \
			skel->links.program_name = NULL; \
			as_output_diagnostic("Failed to attach %s at %s:%s: %s\n", \
				#program_name, env.python_marker_library, symbol_name, \
				strerror(-link_error)); \
			if (required) \
				return (int)link_error; \
		} \
	} while (0)

	if (env.marker_resource) {
		ATTACH_MARKER_UPROBE(python_tool_resource, "agentsight_tool_resource", false);
		env.marker_resource = skel->links.python_tool_resource != NULL;
	}
	ATTACH_MARKER_UPROBE(python_tool_context_bind, "agentsight_tool_context_bind", true);
	ATTACH_MARKER_UPROBE(python_tool_context_unbind, "agentsight_tool_context_unbind", true);
	if (env.marker_switches)
		ATTACH_MARKER_UPROBE(python_tool_context_switch, "agentsight_tool_context_switch", true);

#undef ATTACH_MARKER_UPROBE
	return 0;
}

// Rate limiting check function
static bool should_rate_limit_file(const struct event *e, uint64_t timestamp_ns, bool *add_warning) {
    uint64_t current_second = timestamp_ns / 1000000000ULL;  // Convert to seconds
    *add_warning = false;
    
    // Find/create entry for this PID
    struct per_second_limit *limit = NULL;
    for (int i = 0; i < pid_limit_count; i++) {
        if (pid_limits[i].pid == e->pid) {
            limit = &pid_limits[i];
            break;
        }
    }
    
    if (!limit && pid_limit_count < MAX_PID_LIMITS) {
        limit = &pid_limits[pid_limit_count++];
        limit->pid = e->pid;
        limit->current_second = current_second;
        limit->distinct_file_count = 0;
        limit->should_warn_next = false;
    }
    
    if (!limit) return false;
    
    // New second - reset and check if we need to warn
    if (limit->current_second != current_second) {
        if (limit->should_warn_next) {
            *add_warning = true;
            limit->should_warn_next = false;
        }
        limit->current_second = current_second;
        limit->distinct_file_count = 0;
    }
    
    limit->distinct_file_count++;
    
    // Check if over limit
    if (limit->distinct_file_count > MAX_DISTINCT_FILES_PER_SEC) {
        limit->should_warn_next = true;  // Warn on next event
        return true;  // Drop this event
    }
    
    return false;
}

/* Preserve valid UTF-8, replace invalid bytes in the display path, and let
 * callers add the exact bytes as filepath_hex when replacement was needed. */
static bool escape_file_path(const char *path, char *out, size_t out_len)
{
	const unsigned char *bytes = (const unsigned char *)path;
	size_t len = strnlen(path, MAX_FILE_PATH_LEN);
	size_t pos = 0;
	bool invalid = false;
	static const char hex[] = "0123456789abcdef";

	for (size_t i = 0; i < len && pos + 7 < out_len;) {
		unsigned char c = bytes[i];
		if (c < 0x20) {
			memcpy(out + pos, "\\u00", 4);
			out[pos + 4] = hex[c >> 4];
			out[pos + 5] = hex[c & 15];
			pos += 6;
			i++;
		} else if (c == '"' || c == '\\') {
			out[pos++] = '\\';
			out[pos++] = c;
			i++;
		} else if (c < 0x80) {
			out[pos++] = c;
			i++;
		} else {
			size_t n = c >= 0xc2 && c <= 0xdf ? 2 :
				   c >= 0xe0 && c <= 0xef ? 3 :
				   c >= 0xf0 && c <= 0xf4 ? 4 : 0;
			bool valid = n && i + n <= len;
			for (size_t j = 1; valid && j < n; j++)
				valid = bytes[i + j] >= 0x80 && bytes[i + j] <= 0xbf;
			if (valid && n == 3)
				valid = (c != 0xe0 || bytes[i + 1] >= 0xa0) &&
					(c != 0xed || bytes[i + 1] < 0xa0);
			if (valid && n == 4)
				valid = (c != 0xf0 || bytes[i + 1] >= 0x90) &&
					(c != 0xf4 || bytes[i + 1] < 0x90);
			if (valid) {
				memcpy(out + pos, bytes + i, n);
				pos += n;
				i += n;
			} else {
				memcpy(out + pos, "\\ufffd", 6);
				pos += 6;
				i++;
				invalid = true;
			}
		}
	}
	out[pos] = '\0';
	return invalid;
}

// Shared function to print FILE_OPEN events
static void print_file_open_event(const struct event *e, uint64_t timestamp_ns, uint32_t count, const char *extra_fields)
{
	char comm_esc[TASK_COMM_LEN * 2 + 1];
	char filepath_esc[MAX_FILE_PATH_LEN * 6 + 1];
	bool invalid_path;

	json_escape_field(e->comm, comm_esc, sizeof(comm_esc));
	invalid_path = escape_file_path(e->file_op.filepath, filepath_esc, sizeof(filepath_esc));

	as_output_printf("{");
	as_output_printf("\"timestamp\":%llu,", (unsigned long long)timestamp_ns);
	as_output_printf("\"event\":\"FILE_OPEN\",");
	as_output_printf("\"comm\":\"%s\",", comm_esc);
	as_output_printf("\"pid\":%d,", e->pid);
	as_output_printf("\"count\":%u,", count);
	as_output_printf("\"filepath\":\"%s\",", filepath_esc);
	if (invalid_path) {
		static const char hex[] = "0123456789abcdef";
		const unsigned char *path = (const unsigned char *)e->file_op.filepath;
		as_output_printf("\"filepath_hex\":\"");
		for (size_t i = 0, len = strnlen(e->file_op.filepath, MAX_FILE_PATH_LEN); i < len; i++)
			as_output_printf("%c%c", hex[path[i] >> 4], hex[path[i] & 15]);
		as_output_printf("\",");
	}
	as_output_printf("\"flags\":%d", e->file_op.flags);
	if (e->file_op.resolved) {
		as_output_printf(",\"read\":%s,\"write\":%s,\"exec\":%s,\"layer\":%s,"
		       "\"dev\":%u,\"dev_maj_min\":\"%u:%u\",\"ino\":%llu",
		       e->file_op.access & FILE_ACCESS_READ ? "true" : "false",
		       e->file_op.access & FILE_ACCESS_WRITE ? "true" : "false",
		       e->file_op.access & FILE_ACCESS_EXEC ? "true" : "false",
		       e->file_op.layer ? "true" : "false",
		       e->file_op.dev, major(e->file_op.dev), minor(e->file_op.dev), e->file_op.ino);
		if (e->file_op.path_error)
			as_output_printf(",\"path_error\":%d", e->file_op.path_error);
	}
	print_python_async_context(e);
	
	if (extra_fields && strlen(extra_fields) > 0) {
		as_output_printf(",%s", extra_fields);
	}

	print_container_fields(e->pid);

	as_output_printf("}\n");
	as_output_flush();
}


// Hash function for FILE_OPEN events
static uint64_t hash_file_open(const struct event *e)
{
	uint64_t hash = 5381;
	hash = ((hash << 5) + hash) + e->pid;
	
	// Hash the filepath for FILE_OPEN events
	const char *str = e->file_op.filepath;
	while (*str) {
		hash = ((hash << 5) + hash) + *str++;
	}
	
	return hash;
}

// Get count for FILE_OPEN operations (handles deduplication internally)
static uint32_t get_file_open_count(const struct event *e, uint64_t timestamp_ns, char *warning_msg, size_t warning_msg_size)
{
	/* The resolved path already has a per-(process,file,access,layer) LRU
	 * in BPF. A second path-only dedup would hide a later write or exec. */
	if (e->file_op.resolved) {
		warning_msg[0] = '\0';
		return 1;
	}
	if (e->type != EVENT_TYPE_FILE_OPERATION || !e->file_op.is_open) {
		return 1;  // Return count of 1 for non-FILE_OPEN operations
	}
	
	// Initialize warning message
	warning_msg[0] = '\0';

	/* Exact tool attribution is more important than path aggregation. */
	if (e->correlation_source != ASYNC_CORRELATION_NONE)
		return 1;
	
	// Rate limiting check
	bool add_warning = false;
	if (should_rate_limit_file(e, timestamp_ns, &add_warning)) {
		return 0;  // Drop this event
	}
	
	// Build warning message if needed
	if (add_warning) {
		snprintf(warning_msg, warning_msg_size, "\"rate_limit_warning\":\"Previous second exceeded %d file limit\"", MAX_DISTINCT_FILES_PER_SEC);
	}
	
	uint64_t hash = hash_file_open(e);
	
	// Clean up expired entries first
	for (int i = 0; i < hash_count; i++) {
		if (timestamp_ns - file_hashes[i].timestamp_ns > FILE_DEDUP_WINDOW_NS) {
			// Print aggregated result if count > 1
			if (file_hashes[i].count > 1) {
				if (env.verbose) {
					as_output_diagnostic("DEBUG: Aggregation window expired for FILE_OPEN, count=%u\n",
						file_hashes[i].count);
				}
				// Create fake event structure for aggregated output
				struct event fake_event = {
					.type = EVENT_TYPE_FILE_OPERATION,
					.pid = file_hashes[i].pid,
					.ppid = 0,
					.exit_code = 0,
					.duration_ns = 0,
					.exit_event = false,
					.file_op = {
						.fd = -1,
						.flags = file_hashes[i].flags,
						.is_open = true
					}
				};
				strncpy(fake_event.comm, file_hashes[i].comm, TASK_COMM_LEN - 1);
				fake_event.comm[TASK_COMM_LEN - 1] = '\0';
				strncpy(fake_event.file_op.filepath, file_hashes[i].filepath, MAX_FILE_PATH_LEN - 1);
				fake_event.file_op.filepath[MAX_FILE_PATH_LEN - 1] = '\0';
				print_file_open_event(&fake_event, timestamp_ns, file_hashes[i].count, "\"window_expired\":true");
			}
			
			// Remove expired entry
			file_hashes[i] = file_hashes[hash_count - 1];
			hash_count--;
			i--;
		}
	}
	
	// Check if this hash already exists
	for (int i = 0; i < hash_count; i++) {
		if (file_hashes[i].hash == hash) {
			file_hashes[i].count++;
			file_hashes[i].timestamp_ns = timestamp_ns;
			if (env.verbose) {
				as_output_diagnostic("DEBUG: Aggregating FILE_OPEN for PID %d, count now %u\n",
					e->pid, file_hashes[i].count);
			}
			return 0;  // Return 0 to indicate this should be skipped (duplicate)
		}
	}
	
	// Add new hash entry if we have space
	if (hash_count < MAX_FILE_HASHES) {
		file_hashes[hash_count].hash = hash;
		file_hashes[hash_count].timestamp_ns = timestamp_ns;
		file_hashes[hash_count].count = 1;
		file_hashes[hash_count].pid = e->pid;
		strncpy(file_hashes[hash_count].comm, e->comm, TASK_COMM_LEN - 1);
		file_hashes[hash_count].comm[TASK_COMM_LEN - 1] = '\0';
		strncpy(file_hashes[hash_count].filepath, e->file_op.filepath, MAX_FILE_PATH_LEN - 1);
		file_hashes[hash_count].filepath[MAX_FILE_PATH_LEN - 1] = '\0';
		file_hashes[hash_count].flags = e->file_op.flags;
		hash_count++;
		if (env.verbose) {
			as_output_diagnostic("DEBUG: Created new aggregation entry for FILE_OPEN, PID %d (total entries: %d)\n",
				e->pid, hash_count);
		}
	} else if (env.verbose) {
		as_output_diagnostic("DEBUG: Max aggregation entries reached (%d), cannot track more\n", MAX_FILE_HASHES);
		// just print the event
		print_file_open_event(e, timestamp_ns, 1, NULL);
	}
	
	return 1;  // Return count of 1 for first occurrence
}

// Flush all pending FILE_OPEN aggregations for a specific PID
static void flush_pid_file_opens(pid_t pid, uint64_t timestamp_ns)
{
	int flushed_count = 0;
	for (int i = 0; i < hash_count; i++) {
		if (file_hashes[i].pid == pid && file_hashes[i].count > 1) {
			if (env.verbose) {
				as_output_diagnostic("DEBUG: Flushing FILE_OPEN aggregation on process exit, PID %d, count=%u\n",
					pid, file_hashes[i].count);
			}
			// Create fake event structure for aggregated output
			struct event fake_event = {
				.type = EVENT_TYPE_FILE_OPERATION,
				.pid = file_hashes[i].pid,
				.ppid = 0,
				.exit_code = 0,
				.duration_ns = 0,
				.exit_event = false,
				.file_op = {
					.fd = -1,
					.flags = file_hashes[i].flags,
					.is_open = true
				}
			};
			strncpy(fake_event.comm, file_hashes[i].comm, TASK_COMM_LEN - 1);
			fake_event.comm[TASK_COMM_LEN - 1] = '\0';
			strncpy(fake_event.file_op.filepath, file_hashes[i].filepath, MAX_FILE_PATH_LEN - 1);
			fake_event.file_op.filepath[MAX_FILE_PATH_LEN - 1] = '\0';
			print_file_open_event(&fake_event, timestamp_ns, file_hashes[i].count, "\"reason\":\"process_exit\"");
			flushed_count++;
		}
	}
	
	// Remove all entries for this PID
	int removed_count = 0;
	for (int i = 0; i < hash_count; i++) {
		if (file_hashes[i].pid == pid) {
			// Remove this entry by moving last entry to this position
			file_hashes[i] = file_hashes[hash_count - 1];
			hash_count--;
			removed_count++;
			i--; // Recheck this position since we moved an entry here
		}
	}
	
	if (env.verbose && removed_count > 0) {
		as_output_diagnostic("DEBUG: Cleared %d FILE_OPEN aggregation entries for PID %d (flushed %d)\n",
			removed_count, pid, flushed_count);
	}
}

static void print_exec_event(const struct event *e)
{
	if (env.trace_python_async_context)
		return; /* Control records still maintain the process tracker. */
	char comm_esc[TASK_COMM_LEN * 2 + 1];
	char filename_esc[MAX_FILENAME_LEN * 2 + 1];
	char command_esc[MAX_COMMAND_LEN * 2 + 1];
	const char *full_command = postprocess_full_command(e->full_command, MAX_COMMAND_LEN, e->exit_code);

	json_escape_field(e->comm, comm_esc, sizeof(comm_esc));
	json_escape_field(e->filename, filename_esc, sizeof(filename_esc));
	json_escape_field(full_command, command_esc, sizeof(command_esc));

	as_output_printf("{");
	as_output_printf("\"timestamp\":%llu,", e->timestamp_ns);
	as_output_printf("\"event\":\"EXEC\",");
	as_output_printf("\"comm\":\"%s\",", comm_esc);
	as_output_printf("\"pid\":%d,", e->pid);
	as_output_printf("\"ppid\":%d", e->ppid);
	as_output_printf(",\"filename\":\"%s\"", filename_esc);
	as_output_printf(",\"full_command\":\"%s\"", command_esc);
	print_python_async_context(e);

	print_container_fields(e->pid);
	as_output_printf("}\n");
	as_output_flush();
}

static void print_exit_event(const struct event *e)
{
	char comm_esc[TASK_COMM_LEN * 2 + 1];

	json_escape_field(e->comm, comm_esc, sizeof(comm_esc));

	as_output_printf("{");
	as_output_printf("\"timestamp\":%llu,", e->timestamp_ns);
	as_output_printf("\"event\":\"EXIT\",");
	as_output_printf("\"comm\":\"%s\",", comm_esc);
	as_output_printf("\"pid\":%d,", e->pid);
	as_output_printf("\"ppid\":%d", e->ppid);
	as_output_printf(",\"exit_code\":%u", e->exit_code);
	if (e->duration_ns)
		as_output_printf(",\"duration_ms\":%llu", e->duration_ns / 1000000);

	if (g_exit_mem_fd >= 0) {
		uint32_t mem_pid = (uint32_t)e->pid;
		struct exit_mem_info emem = {};
		if (bpf_map_lookup_elem(g_exit_mem_fd, &mem_pid, &emem) == 0) {
			as_output_printf(",\"vm_hwm_kb\":%llu",
			       (unsigned long long)(emem.hiwater_rss * page_size_kb));
			bpf_map_delete_elem(g_exit_mem_fd, &mem_pid);
		}
	}

	print_container_fields(e->pid);
	as_output_printf("}\n");
	as_output_flush();
}

static void print_bash_readline_event(const struct event *e)
{
	char comm_esc[TASK_COMM_LEN * 2 + 1];
	char command_esc[MAX_COMMAND_LEN * 2 + 1];

	json_escape_field(e->comm, comm_esc, sizeof(comm_esc));
	json_escape_field(e->command, command_esc, sizeof(command_esc));

	as_output_printf("{");
	as_output_printf("\"timestamp\":%llu,", e->timestamp_ns);
	as_output_printf("\"event\":\"BASH_READLINE\",");
	as_output_printf("\"comm\":\"%s\",", comm_esc);
	as_output_printf("\"pid\":%d,", e->pid);
	as_output_printf("\"command\":\"%s\"", command_esc);
	print_container_fields(e->pid);
	as_output_printf("}\n");
	as_output_flush();
}

static void sig_handler(int sig)
{
	exiting = true;
}

static int seed_initial_pids(struct pid_tracker *tracker)
{
	int tracked_count = 0;

	for (int i = 0; i < env.seed_count; i++) {
		pid_t pid = env.seed_pids[i].pid;
		pid_t ppid = env.seed_pids[i].ppid;
		bool already_tracked = pid_tracker_is_tracked(tracker, pid);

		if (pid_tracker_add(tracker, pid, ppid)) {
			if (!already_tracked) {
				add_tracked_pid_to_bpf(pid);
				tracked_count++;
			}
		} else if (env.verbose) {
			as_output_diagnostic("Warning: Failed to add seeded PID %d to tracker (table full)\n", pid);
		}
	}

	return tracked_count;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	if (data && data_sz == sizeof(struct tool_flush) &&
	    ((const struct tool_flush *)data)->type == EVENT_TYPE_TOOL_FLUSH) {
		const struct tool_flush *notice = data;
		if (g_correlated_file_agg_map_fd >= 0)
			flush_matching_file_aggregates(g_correlated_file_agg_map_fd, 0, 0, &notice->context);
		return 0;
	}
	if (data && data_sz == sizeof(struct span_exec) &&
	    ((const struct span_exec *)data)->type == EVENT_TYPE_SPAN_EXEC) {
		print_span_exec_json(data);
		return 0;
	}
	if (!data || data_sz < sizeof(struct event)) {
		if (as_output_sink)
			as_output_sink(as_output_context, 2, "short BPF event", 15);
		return 0;
	}
	const struct event *e = data;
	struct pid_tracker *tracker = (struct pid_tracker *)ctx;

	switch (e->type) {
		case EVENT_TYPE_PROCESS:
			if (e->exit_event) {
				// EXIT event: check if tracked before reporting
				bool is_tracked = pid_tracker_is_tracked(tracker, e->pid);

				// Remove from tracker regardless
				pid_tracker_remove(tracker, e->pid);
				remove_tracked_pid_from_bpf(e->pid);

				/* A fork-only child may never have entered the PID tracker. */
				if (env.trace_python_async_context && g_correlated_file_agg_map_fd >= 0 &&
				    (env.enhancement_event_mask & (AS_SELECT_READ | AS_SELECT_WRITE)))
					flush_matching_file_aggregates(g_correlated_file_agg_map_fd,
								       e->pid, e->process_start_ns, NULL);

				// Only report if tracked (or if in ALL/PROC mode)
				if (!is_tracked && tracker->filter_mode == FILTER_MODE_FILTER) {
					break;
				}

				// Check if this PID has pending rate limit warning
				bool add_warning = false;
				for (int i = 0; i < pid_limit_count; i++) {
					if (pid_limits[i].pid == e->pid && pid_limits[i].should_warn_next) {
						add_warning = true;
						// Remove this entry
						pid_limits[i] = pid_limits[--pid_limit_count];
						break;
					}
				}

				print_exit_event(e);
				if (add_warning) {
					as_output_printf("{\"timestamp\":%llu,\"event\":\"WARNING\","
					       "\"comm\":\"\",\"pid\":%d,"
					       "\"type\":\"FILE_RATE_LIMIT\","
					       "\"message\":\"Process had %d+ file ops per second\"}\n",
					       e->timestamp_ns, e->pid, MAX_DISTINCT_FILES_PER_SEC);
					as_output_flush();
				}

			// Flush all pending FILE_OPEN aggregations for this PID
			flush_pid_file_opens(e->pid, e->timestamp_ns);
			if (g_agg_map_fd >= 0)
				flush_pid_from_agg_map(g_agg_map_fd, e->pid);
		} else {
			bool should_track = should_track_event_process(tracker, e->comm, e->pid, e->ppid);

			if (should_track) {
				pid_tracker_add(tracker, e->pid, e->ppid);
				add_tracked_pid_to_bpf(e->pid);

				print_exec_event(e);
			} else if (tracker->filter_mode == FILTER_MODE_FILTER) {
				break;
			} else {
				if (tracker->filter_mode == FILTER_MODE_PROC) {
					pid_tracker_add(tracker, e->pid, e->ppid);
					add_tracked_pid_to_bpf(e->pid);
				}
				print_exec_event(e);
			}
		}
			break;

		case EVENT_TYPE_BASH_READLINE:
			// Check if should report bash readline for this PID
			if (!should_report_bash_readline(tracker, e->pid)) {
				break;
			}

			print_bash_readline_event(e);
			break;

		case EVENT_TYPE_FILE_RENAME_RESULT:
			/* Attribution was snapshotted in-kernel; never reassign or dedup. */
			print_file_rename_json(e);
			as_output_flush();
			break;
		case EVENT_TYPE_FILE_RESULT:
			print_span_file_json(e);
			as_output_flush();
			break;

		case EVENT_TYPE_FILE_OPERATION:
			// Only handle FILE_OPEN events, skip FILE_CLOSE
			if (!e->file_op.is_open) {
				break;
			}

			// Check if should report file ops for this PID
			if (!should_report_file_ops(tracker, e->pid)) {
				break;
			}

			// Get count for this FILE_OPEN operation
			char warning_msg[128];
			uint32_t count = get_file_open_count(e, e->timestamp_ns, warning_msg, sizeof(warning_msg));

			// Skip if this is a duplicate (count == 0)
			if (count == 0) {
				break;
			}

			// Report the FILE_OPEN event with count
			print_file_open_event(e, e->timestamp_ns, count, strlen(warning_msg) > 0 ? warning_msg : NULL);
			break;

		default:
			// For unknown events, always report immediately
			as_output_printf("{");
			as_output_printf("\"timestamp\":%llu,", e->timestamp_ns);
			as_output_printf("\"event\":\"UNKNOWN\",");
			as_output_printf("\"event_type\":%d", e->type);
			as_output_printf("}\n");
			as_output_flush();
			break;
	}

	return 0;
}

static void print_probe_liveness(const char *kind)
{
	struct timespec ts, wall;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 ||
	    clock_gettime(CLOCK_REALTIME, &wall) != 0)
		return;
	as_output_printf("{\"event\":\"PROBE_LIVENESS\",\"kind\":\"%s\","
	       "\"pid\":0,\"comm\":\"process\",\"timestamp\":%llu,"
	       "\"wall_time_ns\":%llu,\"every\":%u",
	       kind, (unsigned long long)ts.tv_sec * 1000000000ULL + ts.tv_nsec,
	       (unsigned long long)wall.tv_sec * 1000000000ULL + wall.tv_nsec,
	       env.heartbeat_seconds);
	if (kind[0] == 's')
		as_output_printf(",\"trace_fs\":%s,\"trace_net\":%s,\"trace_signals\":%s,"
		       "\"trace_mem\":%s,\"trace_cow\":%s",
		       env.trace_fs ? "true" : "false", env.trace_net ? "true" : "false",
		       env.trace_signals ? "true" : "false", env.trace_mem ? "true" : "false",
		       env.trace_cow ? "true" : "false");
	as_output_printf("}\n");
	as_output_flush();
}


/* Both the CLI and the private library entrypoints use this loader. The Rust
 * wrapper serializes core calls and owns the single-active-instance guard. */
static struct process_bpf *active_skel;
static struct ring_buffer *active_rb;
static uint64_t core_last_flush;
static uint64_t core_last_cgroup_refresh;
static uint64_t core_last_heartbeat;
static int core_pidns_fd = -1;

static void core_reset_fds(void)
{
	if (core_pidns_fd >= 0)
		close(core_pidns_fd);
	core_pidns_fd = -1;
	g_file_open_dropped_fd = g_file_open_prog_fd = -1;
	g_enhancement_dropped_fd = -1;
	g_file_open_drops_reported = 0;
	g_enhancement_drops_reported = 0;
	g_agg_map_fd = g_correlated_file_agg_map_fd = g_tracked_pids_fd = -1;
	g_tracked_cgroups_fd = g_overflow_fd = g_exit_mem_fd = -1;
}

static int core_load(void)
{
	struct process_bpf *skel;
	struct ring_buffer *rb = NULL;
	int err;
	page_size_kb = sysconf(_SC_PAGESIZE) / 1024;
	if (page_size_kb <= 0)
		page_size_kb = 4;
	pid_tracker_init(&pid_tracker, env.command_list, env.command_count, env.filter_mode, env.pid);
	hash_count = pid_limit_count = 0;
	core_reset_fds();
	/* Load and verify BPF application */
	skel = process_bpf__open();
	if (!skel) {
		as_output_diagnostic("Failed to open and load BPF skeleton\n");
		return errno ? -errno : -ENOMEM;
	}

	/* Enhancement needs every open and syscall entry FD bookkeeping. */
	bool resolved_opens = !env.trace_python_async_context && can_trace_resolved_opens();
	if (env.trace_python_async_context && !can_trace_actual_files(env.enhancement_event_mask)) {
		as_output_diagnostic("process: actual file/I/O hooks unavailable; refusing unsafe FD fallback\n");
		err = -EOPNOTSUPP;
		goto cleanup;
	}
	if (env.pidns_pid) {
		char path[64];
		struct stat st;
		snprintf(path, sizeof(path), "/proc/%d/ns/pid", env.pidns_pid);
		/* Pin the namespace so an exiting target cannot cause inode reuse. */
		core_pidns_fd = open(path, O_RDONLY | O_CLOEXEC);
		if (core_pidns_fd < 0 || fstat(core_pidns_fd, &st) != 0) {
			err = -errno;
			as_output_diagnostic("Failed to open PID namespace %s: %s\n", path, strerror(-err));
			goto cleanup;
		}
		env.pidns_dev = st.st_dev;
		env.pidns_ino = st.st_ino;
	}

	bool need_pid_filter = env.filter_mode == FILTER_MODE_FILTER;

	bool need_cgroup_filter = false;
	uint64_t cgroup_filter_id = 0;
	if (env.cgroup_filter_enabled) {
		if (!resolve_cgroup_id_from_path(env.cgroup_filter_path, &cgroup_filter_id)) {
			as_output_diagnostic("Failed to resolve cgroup filter path: %s\n",
			        env.cgroup_filter_path);
			err = -EINVAL;
			goto cleanup;
		}
		need_cgroup_filter = true;
	}
	configure_process_skel(skel, resolved_opens, need_pid_filter,
			       need_cgroup_filter, cgroup_filter_id);

	/* Load & verify BPF programs */
	err = process_bpf__load(skel);
	if (err && resolved_opens) {
		as_output_diagnostic("process: resolved file hook failed to load; using syscall fallback\n");
		process_bpf__destroy(skel);
		skel = process_bpf__open();
		if (!skel) {
			err = -ENOMEM;
			goto cleanup;
		}
		resolved_opens = false;
		configure_process_skel(skel, resolved_opens, need_pid_filter,
				       need_cgroup_filter, cgroup_filter_id);
		err = process_bpf__load(skel);
	} else if (!resolved_opens && !env.trace_python_async_context) {
		as_output_diagnostic("process: resolved file opens unavailable; using syscall fallback\n");
	}
	if (err) {
		as_output_diagnostic("Failed to load and verify BPF skeleton\n");
		goto cleanup;
	}

	g_agg_map_fd = bpf_map__fd(skel->maps.event_agg_map);
	g_correlated_file_agg_map_fd =
		bpf_map__fd(skel->maps.correlated_file_agg_map);
	g_tracked_pids_fd = bpf_map__fd(skel->maps.tracked_pids);
	g_tracked_cgroups_fd = bpf_map__fd(skel->maps.tracked_cgroups);
	g_overflow_fd = bpf_map__fd(skel->maps.agg_overflow_count);
	g_exit_mem_fd = bpf_map__fd(skel->maps.exit_mem);
	g_file_open_dropped_fd = (resolved_opens || env.trace_python_async_context) ?
		bpf_map__fd(skel->maps.file_open_dropped) : -1;
	g_enhancement_dropped_fd = env.trace_python_async_context ?
		bpf_map__fd(skel->maps.enhancement_dropped) : -1;
	g_file_open_prog_fd = resolved_opens ?
		bpf_program__fd(skel->progs.trace_file_open_exit) : -1;

	if (need_cgroup_filter && env.cgroup_filter_children) {
		int cgroups = populate_cgroup_filter_map(env.cgroup_filter_path, true, g_tracked_cgroups_fd);
		if (cgroups < 0) {
			as_output_diagnostic("Failed to populate descendant cgroups from %s: %s\n",
			        env.cgroup_filter_path, strerror(-cgroups));
			err = cgroups;
			goto cleanup;
		}
		if (env.verbose)
			as_output_diagnostic("Loaded cgroup subtree filter entries: %d\n", cgroups);
	}

	int tracked_count = seed_initial_pids(&pid_tracker);
	
	/* Output configuration as JSON */
	if (env.verbose) {
		as_output_diagnostic("Loaded process: trace_fs=%d trace_net=%d trace_signals=%d "
			"trace_mem=%d trace_cow=%d filter_pids=%d filter_cgroup=%d "
			"filter_cgroup_children=%d cgroup_id=%llu seed_pids=%d seeded_tracked=%d\n",
			env.trace_fs, env.trace_net, env.trace_signals,
			env.trace_mem, env.trace_cow, need_pid_filter, need_cgroup_filter,
			env.cgroup_filter_children, (unsigned long long)cgroup_filter_id,
			env.seed_count, tracked_count);
	}

	/* Attach tracepoints */
	err = process_bpf__attach(skel);
	if (err) {
		as_output_diagnostic("Failed to attach BPF skeleton\n");
		goto cleanup;
	}
	if (env.trace_python_async_context) {
		err = attach_python_async_uprobes(skel);
		if (err)
			goto cleanup;
	}

	/* Set up ring buffer polling with pid_tracker as context */
	rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, &pid_tracker, NULL);
	if (!rb) {
		err = errno ? -errno : -ENOMEM;
		as_output_diagnostic("Failed to create ring buffer\n");
		goto cleanup;
	}

	active_skel = skel;
	active_rb = rb;
	core_last_flush = core_last_cgroup_refresh = core_last_heartbeat = 0;
	struct timespec heartbeat_start;
	if (clock_gettime(CLOCK_MONOTONIC, &heartbeat_start) == 0)
		core_last_flush = core_last_heartbeat = (uint64_t)heartbeat_start.tv_sec;
	print_clock_sync_anchor("start");
	if (env.heartbeat_seconds)
		print_probe_liveness("start");
	return 0;
cleanup:
	ring_buffer__free(rb);
	process_bpf__destroy(skel);
	core_reset_fds();
	return err;
}

static int core_poll(int timeout_ms, int wake_fd)
{
	int err;
	if (wake_fd >= 0) {
		struct pollfd fds[2] = {
			{ .fd = ring_buffer__epoll_fd(active_rb), .events = POLLIN },
			{ .fd = wake_fd, .events = POLLIN },
		};
		err = poll(fds, 2, timeout_ms);
		if (err < 0)
			return errno == EINTR ? 0 : -errno;
		if (fds[1].revents)
			return 0;
		/* Bound each pass so a busy producer cannot starve stop/flush. */
		err = ring_buffer__consume_n(active_rb, 4096);
	} else {
		err = ring_buffer__poll(active_rb, timeout_ms);
	}
	if (err == -EINTR)
		return 0;
	if (err < 0)
		return err;
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return -errno;
	uint64_t now = (uint64_t)ts.tv_sec;
	report_file_open_drops();
	report_enhancement_drops();
	if (env.heartbeat_seconds && now - core_last_heartbeat >= env.heartbeat_seconds) {
		print_probe_liveness("alive");
		core_last_heartbeat = now;
	}
	if (env.cgroup_filter_enabled && env.cgroup_filter_children &&
	    now - core_last_cgroup_refresh >= 2) {
		int rc = populate_cgroup_filter_map(env.cgroup_filter_path, true, g_tracked_cgroups_fd);
		if (rc < 0)
			as_output_diagnostic("Failed to refresh cgroup subtree: %s\n", strerror(-rc));
		core_last_cgroup_refresh = now;
	}
	if (now - core_last_flush >= FLUSH_INTERVAL_S) {
		flush_agg_map(g_agg_map_fd);
		flush_correlated_file_agg_map(g_correlated_file_agg_map_fd);
		check_overflow(g_overflow_fd);
		core_last_flush = now;
	}
	return 0;
}

static void core_close(void)
{
	if (!active_skel)
		return;
	/* Stop producers before draining. Context was already copied into records. */
	process_bpf__detach(active_skel);
	if (active_rb)
		ring_buffer__consume(active_rb);
	flush_agg_map(g_agg_map_fd);
	flush_correlated_file_agg_map(g_correlated_file_agg_map_fd);
	check_overflow(g_overflow_fd);
	report_file_open_drops();
	report_enhancement_drops();
	print_clock_sync_anchor("end");
	ring_buffer__free(active_rb);
	process_bpf__destroy(active_skel);
	active_skel = NULL;
	active_rb = NULL;
	core_reset_fds();
	hash_count = pid_limit_count = 0;
}

#ifdef AGENTSIGHT_LIBRARY
int as_core_open(const struct as_core_config *cfg, as_core_output_fn output, void *context)
{
	static bool memlock_configured;
	if (!cfg || !output || active_skel)
		return -EINVAL;
	/* v2 markers supply scheduling boundaries. A partial path pair is invalid. */
	bool marker_switches = !cfg->asyncio_path && !cfg->python_path;
	if (!cfg->marker_path || cfg->pid <= 0 || (cfg->symbol_mask & ~15U))
		return -EINVAL;
	if (!marker_switches &&
	    (!cfg->asyncio_path || !cfg->python_path ||
	     (!(cfg->symbol_mask & 1) && !cfg->task_step_offset) ||
	     (!(cfg->symbol_mask & 2) && !cfg->task_init_offset) ||
	     (!(cfg->symbol_mask & 4) && !cfg->context_copy_offset) ||
	     (!(cfg->symbol_mask & 8) && !cfg->context_run_offset)))
		return -EINVAL;
	memset(&env, 0, sizeof(env));
	env.marker_switches = marker_switches;
	env.marker_resource = marker_switches && cfg->marker_resource;
	as_procfs_root = cfg->procfs_root ? cfg->procfs_root : "/proc";
	as_output_set_sink(output, context);
	/* libbpf is statically linked with hidden symbols, not the host's instance.
	 * Never change the host's resource limits or signal handlers. */
	if (!memlock_configured) {
		int rc = libbpf_set_memlock_rlim(0);
		if (rc)
			return rc;
		memlock_configured = true;
	}
	libbpf_set_print(libbpf_print_fn);
	env.pid = cfg->pid;
	env.filter_mode = FILTER_MODE_FILTER;
	if (!cfg->event_mask || (cfg->event_mask & ~AS_SELECT_ALL))
		return -EINVAL;
	env.enhancement_event_mask = cfg->event_mask;
	env.trace_fs = (cfg->event_mask & ~AS_SELECT_EXEC) != 0;
	env.trace_python_async_context = true;
#define COPY_CORE_PATH(field, value) do { \
	if (!(value) || (value)[0] != '/' || strlen(value) >= sizeof(env.field)) \
		return -EINVAL; \
	strcpy(env.field, value); \
} while (0)
	COPY_CORE_PATH(python_marker_library, cfg->marker_path);
	if (!marker_switches) {
		COPY_CORE_PATH(python_asyncio_path, cfg->asyncio_path);
		COPY_CORE_PATH(python_runtime_path, cfg->python_path);
	}
#undef COPY_CORE_PATH
	env.seed_pids[0] = (struct seed_pid){ .pid = env.pid };
	env.seed_count = 1;
	env.python_task_step_offset = cfg->task_step_offset;
	env.python_task_init_offset = cfg->task_init_offset;
	env.python_context_copy_offset = cfg->context_copy_offset;
	env.python_context_run_offset = cfg->context_run_offset;
	env.python_symbol_mask = cfg->symbol_mask;
	return core_load();
}

int as_core_poll(int timeout_ms, int wake_fd)
{
	return active_rb ? core_poll(timeout_ms, wake_fd) : -EINVAL;
}

/* Called synchronously from the output callback, including the final drain. */
int as_core_resource(void *out, size_t size)
{
	uint32_t zero = 0;
	if (!active_skel || !env.marker_resource ||
	    !out || size != sizeof(struct marker_resource))
		return -EINVAL;
	return bpf_map_lookup_elem(bpf_map__fd(active_skel->maps.worker_resource),
				   &zero, out) == 0 ? 0 : -errno;
}

int as_core_target_changed(void)
{
	uint32_t zero = 0, changed = 0;
	if (!active_skel)
		return -EINVAL;
	if (bpf_map_lookup_elem(bpf_map__fd(active_skel->maps.python_target_changed), &zero, &changed) < 0)
		return -errno;
	return changed ? 1 : 0;
}

void as_core_close(void)
{
	core_close();
	as_output_set_sink(NULL, NULL);
	as_procfs_root = "/proc";
}
#else
int main(int argc, char **argv)
{
	int err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
	if (err)
		return err;
	if (env.cgroup_filter_children && !env.cgroup_filter_enabled) {
		as_output_diagnostic("--cgroup-filter-children requires --cgroup-filter <path>\n");
		return 1;
	}
	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);
	err = core_load();
	if (!err) {
		while (!exiting) {
			err = core_poll(POLL_TIMEOUT_MS, -1);
			if (err < 0) {
				as_output_diagnostic("Error polling ring buffer: %d\n", err);
				break;
			}
		}
		core_close();
	}
	for (int i = 0; i < env.command_count; i++)
		free(env.command_list[i]);
	return err < 0 ? -err : 0;
}
#endif
