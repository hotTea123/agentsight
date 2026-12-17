/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/*
 * Unit tests for map_flush.h pure functions:
 *   - event_type_name()
 *   - json_escape()
 *   - print_summary_json()
 *
 * Compiled with -Itests/ so that <bpf/bpf.h> and <bpf/libbpf.h> resolve
 * to minimal stubs in tests/bpf/ rather than the real libbpf headers.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>
#include <stdint.h>
#define TEST_CORRELATED_BATCH

#ifdef __linux__
#include <linux/types.h>
#else
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

/* ---- headers under test ----------------------------------------------- */
#include "process.h"
#include "process_ext/types.h"
#include "process_ext/map_flush.h"

/* ---- test harness ------------------------------------------------------ */
#define RESET  "\033[0m"
#define RED    "\033[31m"
#define GREEN  "\033[32m"
#define YELLOW "\033[33m"
#define BLUE   "\033[34m"

static int tests_passed = 0;
static int tests_failed = 0;

static void test_assert(bool condition, const char *test_name)
{
	if (condition) {
		printf("[" GREEN "PASS" RESET "] %s\n", test_name);
		tests_passed++;
	} else {
		printf("[" RED "FAIL" RESET "] %s\n", test_name);
		tests_failed++;
	}
}

/* ======================================================================== */
/* Tests for event_type_name()                                               */
/* ======================================================================== */

static void test_event_type_name_known_types(void)
{
	printf("\n" BLUE "Testing event_type_name() — known types:" RESET "\n");

	test_assert(strcmp(event_type_name(EVENT_TYPE_FILE_DELETE),    "FILE_DELETE")    == 0,
	            "FILE_DELETE(10) -> \"FILE_DELETE\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_FILE_RENAME),    "FILE_RENAME")    == 0,
	            "FILE_RENAME(11) -> \"FILE_RENAME\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_DIR_CREATE),     "DIR_CREATE")     == 0,
	            "DIR_CREATE(12) -> \"DIR_CREATE\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_FILE_TRUNCATE),  "FILE_TRUNCATE")  == 0,
	            "FILE_TRUNCATE(13) -> \"FILE_TRUNCATE\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_CHDIR),          "CHDIR")          == 0,
	            "CHDIR(14) -> \"CHDIR\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_WRITE),          "WRITE")          == 0,
	            "WRITE(15) -> \"WRITE\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_NET_BIND),       "NET_BIND")       == 0,
	            "NET_BIND(20) -> \"NET_BIND\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_NET_LISTEN),     "NET_LISTEN")     == 0,
	            "NET_LISTEN(21) -> \"NET_LISTEN\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_NET_CONNECT),    "NET_CONNECT")    == 0,
	            "NET_CONNECT(22) -> \"NET_CONNECT\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_NET_ACCEPT),     "NET_ACCEPT")     == 0,
	            "NET_ACCEPT(23) -> \"NET_ACCEPT\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_PGRP_CHANGE),    "PGRP_CHANGE")    == 0,
	            "PGRP_CHANGE(30) -> \"PGRP_CHANGE\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_SESSION_CREATE), "SESSION_CREATE") == 0,
	            "SESSION_CREATE(31) -> \"SESSION_CREATE\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_SIGNAL_SEND),    "SIGNAL_SEND")    == 0,
	            "SIGNAL_SEND(32) -> \"SIGNAL_SEND\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_PROC_FORK),      "PROC_FORK")      == 0,
	            "PROC_FORK(33) -> \"PROC_FORK\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_MMAP_SHARED),    "MMAP_SHARED")    == 0,
	            "MMAP_SHARED(40) -> \"MMAP_SHARED\"");
	test_assert(strcmp(event_type_name(EVENT_TYPE_COW_FAULT),      "COW_FAULT")      == 0,
	            "COW_FAULT(41) -> \"COW_FAULT\"");
}

static void test_event_type_name_unknown(void)
{
	printf("\n" BLUE "Testing event_type_name() — unknown type:" RESET "\n");

	test_assert(strcmp(event_type_name(0),   "UNKNOWN") == 0,
	            "type 0 -> \"UNKNOWN\"");
	test_assert(strcmp(event_type_name(99),  "UNKNOWN") == 0,
	            "type 99 -> \"UNKNOWN\"");
	test_assert(strcmp(event_type_name(255), "UNKNOWN") == 0,
	            "type 255 -> \"UNKNOWN\"");
}

/* ======================================================================== */
/* Tests for json_escape()                                                   */
/* ======================================================================== */

static void test_json_escape_plain_string(void)
{
	printf("\n" BLUE "Testing json_escape() — plain string:" RESET "\n");

	char dst[128];
	json_escape("hello world", dst, sizeof(dst));
	test_assert(strcmp(dst, "hello world") == 0,
	            "plain string passes through unchanged");
}

static void test_json_escape_backslash(void)
{
	printf("\n" BLUE "Testing json_escape() — backslash:" RESET "\n");

	char dst[128];
	json_escape("a\\b", dst, sizeof(dst));
	test_assert(strcmp(dst, "a\\\\b") == 0,
	            "backslash is doubled: a\\b -> a\\\\b");
}

static void test_json_escape_double_quote(void)
{
	printf("\n" BLUE "Testing json_escape() — double quote:" RESET "\n");

	char dst[128];
	json_escape("say \"hi\"", dst, sizeof(dst));
	test_assert(strcmp(dst, "say \\\"hi\\\"") == 0,
	            "double quotes are escaped: \" -> \\\"");
}

static void test_json_escape_newline(void)
{
	printf("\n" BLUE "Testing json_escape() — newline:" RESET "\n");

	char dst[128];
	json_escape("line1\nline2", dst, sizeof(dst));
	test_assert(strcmp(dst, "line1\\nline2") == 0,
	            "newline is escaped: \\n -> \\\\n");
}

static void test_json_escape_tab(void)
{
	printf("\n" BLUE "Testing json_escape() — tab:" RESET "\n");

	char dst[128];
	json_escape("col1\tcol2", dst, sizeof(dst));
	test_assert(strcmp(dst, "col1\\tcol2") == 0,
	            "tab is escaped: \\t -> \\\\t");
}

static void test_json_escape_mixed(void)
{
	printf("\n" BLUE "Testing json_escape() — mixed special chars:" RESET "\n");

	char dst[256];
	/* Input: \  "  newline  tab  plain */
	json_escape("\\\"\n\t!", dst, sizeof(dst));
	test_assert(strcmp(dst, "\\\\\\\"\\n\\t!") == 0,
	            "mixed special characters all escaped correctly");
}

static void test_json_escape_empty_string(void)
{
	printf("\n" BLUE "Testing json_escape() — empty string:" RESET "\n");

	char dst[32] = "sentinel";
	json_escape("", dst, sizeof(dst));
	test_assert(dst[0] == '\0', "empty input produces empty output");
}

static void test_json_escape_truncation(void)
{
	printf("\n" BLUE "Testing json_escape() — truncation when dst is small:" RESET "\n");

	/* Destination has room for only 4 bytes including NUL. */
	char dst[4];
	json_escape("abcdefgh", dst, sizeof(dst));
	/* Must be NUL-terminated and at most 3 payload chars. */
	test_assert(strlen(dst) <= 3, "output is bounded by dst_size");
	test_assert(memchr(dst, '\0', sizeof(dst)) != NULL,
	            "output is NUL-terminated");
}

/* ======================================================================== */
/* Tests for print_summary_json()                                             */
/* ======================================================================== */

/*
 * Capture stdout by redirecting to a pipe, call print_summary_json(), then
 * read back the output.  Returns the number of bytes read (0 on error).
 */
static int capture_print_summary_json(const struct agg_key *key,
				      const struct agg_value *val,
				      char *buf, size_t buf_size)
{
	int pipefd[2];
	if (pipe(pipefd) != 0)
		return -1;

	fflush(stdout);
	int saved_stdout = dup(STDOUT_FILENO);
	if (saved_stdout < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}

	if (dup2(pipefd[1], STDOUT_FILENO) < 0) {
		close(saved_stdout);
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	close(pipefd[1]);

	print_summary_json(key, val);
	fflush(stdout);

	/* Restore stdout */
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdout);

	/* Read captured output */
	ssize_t n = read(pipefd[0], buf, buf_size - 1);
	close(pipefd[0]);
	if (n < 0)
		return -1;
	buf[n] = '\0';
	return (int)n;
}

static int capture_print_rename_json(const struct event *event, char *buf, size_t size)
{
	FILE *stream = tmpfile();
	if (!stream)
		return -1;
	fflush(stdout);
	int saved = dup(STDOUT_FILENO);
	if (saved < 0 || dup2(fileno(stream), STDOUT_FILENO) < 0) {
		if (saved >= 0)
			close(saved);
		fclose(stream);
		return -1;
	}
	print_file_rename_json(event);
	fflush(stdout);
	dup2(saved, STDOUT_FILENO);
	close(saved);
	rewind(stream);
	size_t n = fread(buf, 1, size - 1, stream);
	buf[n] = '\0';
	fclose(stream);
	return (int)n;
}

static void test_rename_results(void)
{
	struct event event = {
		.type = EVENT_TYPE_FILE_RENAME_RESULT,
		.pid = 42, .tid = 43, .timestamp_ns = 1234, .duration_ns = 50,
		.correlation_source = ASYNC_CORRELATION_TASK,
		.task_id = 17, .bound_task_id = 17,
		.file_rename = {
			.source_path = "/tmp/b\\\".tmp",
			.destination_path = "/tmp/b.md",
			.source_dirfd = -100, .destination_dirfd = -100,
			.result = -13, .variant = 1,
		},
	};
	memset(event.tool_context.trace_id, 0x11, TRACE_ID_SIZE);
	memset(event.tool_context.span_id, 0x22, SPAN_ID_SIZE);
	char buf[4096];
	test_assert(capture_print_rename_json(&event, buf, sizeof(buf)) > 0,
	            "rename failure is serialized");
	test_assert(strstr(buf, "\"syscall_return\":-13") != NULL,
	            "rename preserves signed kernel return");
	test_assert(strstr(buf, "\"syscall_errno\":13") != NULL,
	            "rename serializes errno");
	test_assert(strstr(buf, "\"syscall_name\":\"renameat\"") != NULL,
	            "rename preserves syscall variant");
	test_assert(strstr(buf, "\"count\":1") != NULL,
	            "rename is a single operation");
	test_assert(strstr(buf, "\"agentsight_parent_span_id\":\"2222222222222222\"") != NULL,
	            "rename preserves snapshotted parent");
	test_assert(strstr(buf, "/tmp/b\\\\\\\".tmp") != NULL,
	            "rename escapes source path");
	event.file_rename.result = 0;
	capture_print_rename_json(&event, buf, sizeof(buf));
	test_assert(strstr(buf, "\"syscall_return\":0") != NULL &&
	            strstr(buf, "\"syscall_errno\"") == NULL,
	            "successful rename does not invent an error");
	event.correlation_source = ASYNC_CORRELATION_NONE;
	test_assert(capture_print_rename_json(&event, buf, sizeof(buf)) == 0,
	            "uncorrelated rename cannot become a correlated record");
}

static int capture_print_correlated_file_json(
	const struct correlated_file_key *key,
	const struct correlated_file_value *val,
	char *buf,
	size_t buf_size)
{
	int pipefd[2];
	if (pipe(pipefd) != 0)
		return -1;

	fflush(stdout);
	int saved_stdout = dup(STDOUT_FILENO);
	if (saved_stdout < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	if (dup2(pipefd[1], STDOUT_FILENO) < 0) {
		close(saved_stdout);
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	close(pipefd[1]);

	print_correlated_file_json(key, val);
	fflush(stdout);
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdout);

	ssize_t n = read(pipefd[0], buf, buf_size - 1);
	close(pipefd[0]);
	if (n < 0)
		return -1;
	buf[n] = '\0';
	return (int)n;
}

static void test_print_summary_json_basic_fields(void)
{
	printf("\n" BLUE "Testing print_summary_json() — basic JSON fields:" RESET "\n");

	struct agg_key key;
	struct agg_value val;

	memset(&key, 0, sizeof(key));
	memset(&val, 0, sizeof(val));

	key.pid        = 1234;
	key.event_type = EVENT_TYPE_FILE_DELETE;
	strncpy(key.detail, "/tmp/foo.txt", DETAIL_LEN - 1);

	val.last_ts      = 9876543210ULL;
	val.count        = 7;
	val.total_bytes  = 0; /* not printed when 0 */
	strncpy(val.comm, "myproc", TASK_COMM_LEN - 1);

	char buf[1024];
	int n = capture_print_summary_json(&key, &val, buf, sizeof(buf));

	test_assert(n > 0, "print_summary_json produced non-empty output");
	printf("  Output: %s", buf);

	/* Required fields */
	test_assert(strstr(buf, "\"timestamp\":9876543210") != NULL,
	            "output contains correct timestamp");
	test_assert(strstr(buf, "\"event\":\"SUMMARY\"") != NULL,
	            "output contains event:SUMMARY");
	test_assert(strstr(buf, "\"comm\":\"myproc\"") != NULL,
	            "output contains correct comm");
	test_assert(strstr(buf, "\"pid\":1234") != NULL,
	            "output contains correct pid");
	test_assert(strstr(buf, "\"type\":\"FILE_DELETE\"") != NULL,
	            "output contains correct type");
	test_assert(strstr(buf, "\"detail\":\"/tmp/foo.txt\"") != NULL,
	            "output contains correct detail");
	test_assert(strstr(buf, "\"count\":7") != NULL,
	            "output contains correct count");
}

static void test_network_summary_endpoint_fields(void)
{
	struct agg_key key = {0};
	struct agg_value val = {0};
	char buf[1024];
	key.pid = 42;
	key.process_start_ns = 123456;
	val.count = 1;
	val.last_ts = 789;
	strncpy(val.comm, "agent", TASK_COMM_LEN - 1);

	key.event_type = EVENT_TYPE_NET_LISTEN;
	strncpy(key.detail, "127.0.0.1:8080", DETAIL_LEN - 1);
	capture_print_summary_json(&key, &val, buf, sizeof(buf));
	test_assert(strstr(buf, "\"process_start_ns\":123456") != NULL,
		    "network summary includes process instance");
	test_assert(strstr(buf, "\"local_endpoint\":\"127.0.0.1:8080\"") != NULL,
		    "listener summary has local endpoint");

	key.event_type = EVENT_TYPE_NET_ACCEPT;
	strncpy(key.detail, "127.0.0.1:54321", DETAIL_LEN - 1);
	strncpy(key.local_endpoint, "127.0.0.1:8080", DETAIL_LEN - 1);
	capture_print_summary_json(&key, &val, buf, sizeof(buf));
	test_assert(strstr(buf, "\"local_endpoint\":\"127.0.0.1:8080\"") != NULL,
		    "accept summary has local endpoint");
	test_assert(strstr(buf, "\"peer_endpoint\":\"127.0.0.1:54321\"") != NULL,
		    "accept summary has peer endpoint");
}

static void test_print_summary_json_optional_total_bytes(void)
{
	printf("\n" BLUE "Testing print_summary_json() — optional total_bytes field:" RESET "\n");

	struct agg_key key;
	struct agg_value val;

	memset(&key, 0, sizeof(key));
	memset(&val, 0, sizeof(val));

	key.pid        = 1;
	key.event_type = EVENT_TYPE_WRITE;
	val.last_ts    = 1ULL;
	val.count      = 1;
	val.total_bytes = 0; /* should be absent */
	strncpy(val.comm, "a", TASK_COMM_LEN - 1);

	char buf[1024];
	int n = capture_print_summary_json(&key, &val, buf, sizeof(buf));
	test_assert(n > 0, "output is non-empty (zero total_bytes)");
	test_assert(strstr(buf, "\"total_bytes\"") == NULL,
	            "total_bytes absent when 0");

	/* Now set total_bytes > 0 */
	val.total_bytes = 4096;
	n = capture_print_summary_json(&key, &val, buf, sizeof(buf));
	test_assert(n > 0, "output is non-empty (non-zero total_bytes)");
	test_assert(strstr(buf, "\"total_bytes\":4096") != NULL,
	            "total_bytes present when non-zero");
}

static void test_print_summary_json_network_fields(void)
{
	struct agg_key key = {.pid = 42, .event_type = EVENT_TYPE_NET_BIND,
		.port = 54321, .protocol = 17};
	struct agg_value val = {.last_ts = 1, .count = 1};
	strcpy(key.detail, "127.0.0.1:54321");
	strcpy(val.comm, "python");
	char buf[1024];
	int n = capture_print_summary_json(&key, &val, buf, sizeof(buf));
	test_assert(n > 0 && strstr(buf, "\"protocol\":\"udp\",\"port\":54321"),
	            "datagram bind includes protocol and assigned port");
	key.protocol = 0;
	n = capture_print_summary_json(&key, &val, buf, sizeof(buf));
	test_assert(n > 0 && !strstr(buf, "\"protocol\"") &&
	            strstr(buf, "\"port\":54321") &&
	            strstr(buf, "\"address\":\"127.0.0.1\""),
	            "bind summary carries requested port and address without protocol");
}

static void test_print_summary_json_optional_extra(void)
{
	printf("\n" BLUE "Testing print_summary_json() — optional extra field:" RESET "\n");

	struct agg_key key;
	struct agg_value val;

	memset(&key, 0, sizeof(key));
	memset(&val, 0, sizeof(val));

	key.pid        = 1;
	key.event_type = EVENT_TYPE_FILE_RENAME;
	val.last_ts    = 1ULL;
	val.count      = 1;
	strncpy(val.comm, "mv", TASK_COMM_LEN - 1);
	val.extra[0] = '\0'; /* empty — should be absent */

	char buf[1024];
	int n = capture_print_summary_json(&key, &val, buf, sizeof(buf));
	test_assert(n > 0, "output is non-empty (empty extra)");
	test_assert(strstr(buf, "\"extra\"") == NULL,
	            "extra absent when empty");

	/* Set a non-empty extra */
	strncpy(val.extra, "/new/name.txt", MAX_FILENAME_LEN - 1);
	n = capture_print_summary_json(&key, &val, buf, sizeof(buf));
	test_assert(n > 0, "output is non-empty (non-empty extra)");
	test_assert(strstr(buf, "\"extra\":\"/new/name.txt\"") != NULL,
	            "extra present when non-empty");
}

static void test_print_summary_json_escaped_fields(void)
{
	printf("\n" BLUE "Testing print_summary_json() — escaped special characters:" RESET "\n");

	struct agg_key key;
	struct agg_value val;

	memset(&key, 0, sizeof(key));
	memset(&val, 0, sizeof(val));

	key.pid        = 1;
	key.event_type = EVENT_TYPE_WRITE;
	/* detail with double-quote */
	strncpy(key.detail, "path/with\"quote", DETAIL_LEN - 1);
	val.last_ts    = 1ULL;
	val.count      = 1;
	/* comm with backslash */
	strncpy(val.comm, "a\\b", TASK_COMM_LEN - 1);

	char buf[1024];
	int n = capture_print_summary_json(&key, &val, buf, sizeof(buf));
	test_assert(n > 0, "output is non-empty");
	printf("  Output: %s", buf);

	test_assert(strstr(buf, "\\\"quote") != NULL,
	            "double-quote in detail is escaped");
	test_assert(strstr(buf, "a\\\\b") != NULL,
	            "backslash in comm is escaped");
}

static void test_print_summary_json_newline_terminated(void)
{
	printf("\n" BLUE "Testing print_summary_json() — output ends with newline:" RESET "\n");

	struct agg_key key;
	struct agg_value val;

	memset(&key, 0, sizeof(key));
	memset(&val, 0, sizeof(val));
	key.pid        = 1;
	key.event_type = EVENT_TYPE_CHDIR;
	val.last_ts    = 1ULL;
	val.count      = 1;
	strncpy(val.comm, "sh", TASK_COMM_LEN - 1);

	char buf[1024];
	int n = capture_print_summary_json(&key, &val, buf, sizeof(buf));
	test_assert(n > 0, "output is non-empty");
	test_assert(buf[n - 1] == '\n', "output ends with newline");
}

static void test_print_correlated_write_json(void)
{
	printf("\n" BLUE "Testing correlated file JSON:" RESET "\n");

	struct correlated_file_key key = {
		.pid = 1234,
		.tid = 1235,
		.event_type = EVENT_TYPE_WRITE,
		.task_id = 0xaaaabbbbccccULL,
		.bound_task_id = 0xaaaabbbbccccULL,
		.correlation_source = ASYNC_CORRELATION_TASK,
	};
	struct correlated_file_value val = {
		.count = 2,
		.total_bytes = 142,
		.last_ts = 9876543210ULL,
	};
	memset(key.tool_context.trace_id, 0x11, sizeof(key.tool_context.trace_id));
	memset(key.tool_context.span_id, 0x22, sizeof(key.tool_context.span_id));
	key.tool_context.trace_flags = 1;
	strncpy(key.filepath, "/tmp/context.tmp", sizeof(key.filepath) - 1);
	strncpy(val.comm, "python3", sizeof(val.comm) - 1);

	char buf[2048];
	int n = capture_print_correlated_file_json(&key, &val, buf, sizeof(buf));
	test_assert(n > 0, "correlated write output is non-empty");
	test_assert(strstr(buf, "\"event\":\"FILE_WRITE\"") != NULL,
	            "write output has FILE_WRITE event");
	test_assert(strstr(buf, "\"filepath\":\"/tmp/context.tmp\"") != NULL,
	            "write output keeps descriptor path");
	test_assert(strstr(buf, "\"total_bytes\":142") != NULL,
	            "write output keeps total bytes");
	test_assert(strstr(buf, "\"agentsight_correlation_source\":\"task\"") != NULL,
	            "write output keeps task correlation");
}

/* ======================================================================== */
/* Summary                                                                   */
/* ======================================================================== */

static void result_sink(void *context, int kind, const char *data, size_t length)
{
	if (kind == 0 && length < 4096) {
		memcpy(context, data, length);
		((char *)context)[length] = 0;
	}
}

static void test_span_file_results(void)
{
	struct event e = {.type = EVENT_TYPE_FILE_RESULT, .pid = 42, .tid = 43,
		.timestamp_ns = 1234, .duration_ns = 51, .correlation_source = ASYNC_CORRELATION_TASK};
	strcpy(e.file_result.filepath, "relative\\\"file");
	e.file_result.dirfd = 7;
	memset(e.tool_context.trace_id, 0x11, TRACE_ID_SIZE);
	memset(e.tool_context.span_id, 0x22, SPAN_ID_SIZE);
	unsigned kinds[] = {AS_FILE_OPEN, AS_FILE_DELETE, AS_DIR_CREATE, AS_DIR_DELETE, AS_FILE_TRUNCATE};
	const char *names[] = {"FILE_OPEN", "FILE_DELETE", "DIR_CREATE", "DIR_DELETE", "FILE_TRUNCATE"};
	char buf[4096], expected[100];
	for (unsigned i = 0; i < sizeof(kinds)/sizeof(kinds[0]); i++) {
		e.file_result.kind = kinds[i];
		for (int failure = 0; failure <= 1; failure++) {
			e.file_result.result = failure ? -13 : 0;
			buf[0] = 0;
			as_output_set_sink(result_sink, buf);
			bool emitted = print_span_file_json(&e);
			as_output_set_sink(NULL, NULL);
			snprintf(expected, sizeof(expected), "\"event\":\"%s\"", names[i]);
			test_assert(emitted && strstr(buf, expected), "file result retains event kind");
			test_assert(strstr(buf, failure ? "\"outcome\":\"error\"" : "\"outcome\":\"success\""), "file result outcome");
			test_assert(strstr(buf, failure ? "\"syscall_errno\":13" : "\"syscall_errno\":0"), "file result errno");
			test_assert(strstr(buf, "\"dirfd\":7") && strstr(buf, "\"duration_ns\":51"), "file result dirfd and duration");
		}
	}
	e.file_result.variant = 4;
	e.file_result.result = 9;
	as_output_set_sink(result_sink, buf);
	print_span_file_json(&e);
	as_output_set_sink(NULL, NULL);
	test_assert(strstr(buf, "\"syscall_name\":\"openat2\"") && strstr(buf, "\"requested_length\":0"), "O_TRUNC reports original syscall and zero length");
	e.correlation_source = ASYNC_CORRELATION_NONE;
	test_assert(!print_span_file_json(&e), "unbound result is not evidence");
	struct correlated_file_key key = {.pid = 42, .event_type = EVENT_TYPE_READ,
		.syscall_errno = 9, .correlation_source = ASYNC_CORRELATION_TASK};
	struct correlated_file_value val = {.count = 2, .first_ts = 100, .last_ts = 120,
		.timed_count = 2, .syscall_time_sum_ns = 8, .max_syscall_duration_ns = 5};
	as_output_set_sink(result_sink, buf);
	print_correlated_file_json(&key, &val);
	as_output_set_sink(NULL, NULL);
	test_assert(strstr(buf, "\"event\":\"FILE_READ\"") && strstr(buf, "\"total_bytes\":0"), "failed read keeps zero bytes");
	test_assert(strstr(buf, "\"syscall_errno\":9") && strstr(buf, "\"aggregated\":true"), "read failure aggregation");
	test_assert(strstr(buf, "\"first_timestamp_ns\":100") && strstr(buf, "\"last_timestamp_ns\":120"), "read observation interval");
	test_assert(strstr(buf, "\"timestamp\":100") && strstr(buf, "\"duration_ns\":20"), "aggregate span starts at first entry and covers interval");
	test_assert(strstr(buf, "\"elapsed_time_with_gaps_ns\":20") && strstr(buf, "\"syscall_time_sum_ns\":8"), "coverage and syscall sum remain different");
	test_assert(strstr(buf, "\"max_syscall_duration_ns\":5") && strstr(buf, "\"timing_complete\":true"), "maximum and timing completeness exported");
	val.timed_count = 1;
	as_output_set_sink(result_sink, buf);
	print_correlated_file_json(&key, &val);
	as_output_set_sink(NULL, NULL);
	test_assert(strstr(buf, "\"timing_complete\":false") && !strstr(buf, "\"duration_ns\":"), "incomplete timing is not presented as zero latency");
}

static unsigned batch_records, batch_emitted;
static bool batch_error;
int bpf_map_lookup_and_delete_batch(int fd, void *in, void *out, void *keys,
	void *values, uint32_t *count, const struct bpf_map_batch_opts *opts)
{
	(void)fd; (void)in; (void)out; (void)opts;
	if (batch_error) { errno = EINVAL; return -1; }
	struct correlated_file_key *k = keys;
	struct correlated_file_value *v = values;
	*count = batch_records;
	for (unsigned i = 0; i < batch_records; i++) {
		k[i].pid = i + 1;
		k[i].event_type = EVENT_TYPE_READ;
		k[i].correlation_source = ASYNC_CORRELATION_TASK;
		v[i].count = v[i].timed_count = 1;
		v[i].first_ts = 100; v[i].last_ts = 120;
		v[i].syscall_time_sum_ns = v[i].max_syscall_duration_ns = 20;
	}
	batch_records = 0;
	errno = ENOENT; /* valid non-empty final batch */
	return -1;
}
static void batch_sink(void *unused, int kind, const char *data, size_t length)
{
	(void)unused; (void)data; (void)length;
	if (kind == 0) batch_emitted++;
}
static void test_correlated_batch_flush(void)
{
	as_output_set_sink(batch_sink, NULL);
	batch_records = 100;
	flush_correlated_file_agg_map(1);
	test_assert(batch_emitted == 100, "periodic flush drains more than 64 entries once, including ENOENT final batch");
	flush_correlated_file_agg_map(1);
	test_assert(batch_emitted == 100, "second flush does not duplicate consumed entries");
	batch_error = true;
	flush_correlated_file_agg_map(1);
	test_assert(batch_emitted == 100, "failed batch does not serialize uninitialized values");
	as_output_set_sink(NULL, NULL);
}

static struct correlated_file_key pending[5];

int bpf_map_get_next_key(int fd, const void *key, void *next_key)
{
	(void)fd;
	unsigned i = 0;
	if (key) {
		while (i < 5 && memcmp(&pending[i], key, sizeof(pending[i])))
			i++;
		i = i < 5 ? i + 1 : 0;
	}
	while (i < 5 && !pending[i].pid)
		i++;
	if (i == 5) {
		errno = ENOENT;
		return -1;
	}
	memcpy(next_key, &pending[i], sizeof(pending[i]));
	return 0;
}

int bpf_map_lookup_and_delete_elem(int fd, const void *key, void *value)
{
	(void)fd;
	for (unsigned i = 0; i < 5; i++) {
		if (memcmp(&pending[i], key, sizeof(pending[i])))
			continue;
		pending[i].pid = 0;
		*(struct correlated_file_value *)value = (struct correlated_file_value){ .count = 1 };
		return 0;
	}
	errno = ENOENT;
	return -1;
}

static void test_selective_flush(void)
{
	struct tool_span_context tool = { .trace_id = {1}, .span_id = {2} };
	for (unsigned i = 0; i < 5; i++)
		pending[i] = (struct correlated_file_key){
			.pid = i < 2 ? 42 : 43, .tid = i + 1, .process_start_ns = i == 1 ? 200 : 100,
			.tool_context = tool, .event_type = EVENT_TYPE_READ, .correlation_source = ASYNC_CORRELATION_TASK,
		};
	pending[3].tool_context.trace_id[15]++;
	pending[4].tool_context.span_id[7]++;
	as_output_set_sink(batch_sink, NULL);
	batch_emitted = 0;
	flush_matching_file_aggregates(1, 42, 100, NULL);
	test_assert(batch_emitted == 1 && !pending[0].pid && pending[1].pid, "exit excludes reused PID and other processes");
	flush_matching_file_aggregates(1, 0, 0, &tool);
	flush_matching_file_aggregates(1, 0, 0, &tool);
	test_assert(batch_emitted == 3 && !pending[1].pid && !pending[2].pid, "tool flush takes all matching processes exactly once");
	test_assert(pending[3].pid && pending[4].pid, "tool flush requires both full trace and span IDs");
	as_output_set_sink(NULL, NULL);
}

static void test_exec_result(void)
{
	char buf[4096] = {};
	struct span_exec e = { .pid = 11, .tid = 12, .ppid = 7, .timestamp_ns = 41, .duration_ns = 83,
		.result = -13, .execveat = true, .correlation_source = ASYNC_CORRELATION_PROCESS,
		.filename = "denied", .full_command = "a\0中\r\1\"\xe4\xb8", .command_truncated = true, .arg_len = 10 };
	as_output_set_sink(result_sink, buf);
	print_span_exec_json(&e);
	test_assert(strstr(buf, "\"full_command\":\"a 中\\u000d\\u0001\\\"\"") &&
		strstr(buf, "\"command_truncated\":true"), "exec escapes controls and discards partial UTF-8");
	test_assert(strstr(buf, "\"syscall_return\":-13") && strstr(buf, "\"syscall_errno\":13") &&
		strstr(buf, "\"outcome\":\"error\"") && strstr(buf, "\"syscall_name\":\"execveat\""), "exec preserves failure");
	e.result = 0;
	e.execveat = false;
	print_span_exec_json(&e);
	test_assert(strstr(buf, "\"duration_ns\":83") && strstr(buf, "\"syscall_errno\":0") &&
		strstr(buf, "\"outcome\":\"success\"") && strstr(buf, "\"tid\":12"), "exec success preserves duration and entry thread");
	as_output_set_sink(NULL, NULL);
}

static void print_test_summary(void)
{
	printf("\n" YELLOW "===== Test Summary =====" RESET "\n");
	printf("Tests passed: " GREEN "%d" RESET "\n", tests_passed);
	printf("Tests failed: " RED   "%d" RESET "\n", tests_failed);
	printf("Total tests:  %d\n", tests_passed + tests_failed);
	if (tests_failed == 0)
		printf(GREEN "All tests passed!" RESET "\n");
	else
		printf(RED "Some tests failed!" RESET "\n");
}

int main(void)
{
	printf(BLUE "===== map_flush.h Test Suite =====" RESET "\n");
	printf("Testing functions from process_ext/map_flush.h\n");

	/* event_type_name */
	test_event_type_name_known_types();
	test_event_type_name_unknown();

	/* json_escape */
	test_json_escape_plain_string();
	test_json_escape_backslash();
	test_json_escape_double_quote();
	test_json_escape_newline();
	test_json_escape_tab();
	test_json_escape_mixed();
	test_json_escape_empty_string();
	test_json_escape_truncation();

	/* print_summary_json */
	test_print_summary_json_basic_fields();
	test_network_summary_endpoint_fields();
	test_print_summary_json_optional_total_bytes();
	test_print_summary_json_network_fields();
	test_print_summary_json_optional_extra();
	test_print_summary_json_escaped_fields();
	test_print_summary_json_newline_terminated();
	test_print_correlated_write_json();
	test_rename_results();
	test_span_file_results();
	test_correlated_batch_flush();
	test_selective_flush();
	test_exec_result();

	print_test_summary();
	return (tests_failed > 0) ? 1 : 0;
}
