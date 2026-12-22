/* Minimal real capture host. Does not create/export spans or launch a collector. */
#include "agentsight.h"
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

static void check(AgentsightHandle *h, int rc)
{
    if (rc < 0) {
        char error[2048] = {0};
        agentsight_get_last_error(h, error, sizeof(error));
        fprintf(stderr, "AgentSight error %d: %s\n", rc, error);
        agentsight_free(h);
        exit(1);
    }
}

static void json_string(const char *s)
{
    if (!s) {
        fputs("null", stdout);
        return;
    }
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if (*p < 0x20) printf("\\u%04x", *p);
        else {
            if (*p == '"' || *p == '\\') putchar('\\');
            putchar(*p);
        }
    }
    putchar('"');
}

static void drain(AgentsightHandle *h)
{
    for (;;) {
        AgentsightEvent *events[16];
        int count = agentsight_poll_events(h, events, 16);
        check(h, count);
        if (!count) break;
        struct timespec received;
        assert(clock_gettime(CLOCK_MONOTONIC, &received) == 0);
        for (int i = 0; i < count; ++i) {
            const AgentsightEvent *e = events[i];
            printf("{\"pid\":%u,\"tid\":%u,\"trace_flags\":%u,\"payload_json_len\":%u,",
                   e->pid, e->tid, e->trace_flags, e->payload_json_len);
            printf("\"schema_version\":%u,\"event_type\":%u,\"wall_time_ns\":%llu,\"timestamp_ns\":%llu,\"duration_ns\":%llu,\"received_ns\":%llu,\"trace_id\":\"",
                   e->schema_version, e->event_type, (unsigned long long)e->wall_time_ns, (unsigned long long)e->timestamp_ns,
                   (unsigned long long)e->duration_ns, received.tv_sec * 1000000000ULL + received.tv_nsec);
            for (unsigned j = 0; j < 16; j++) printf("%02x", e->trace_id[j]);
            printf("\",\"parent_span_id\":\"");
            for (unsigned j = 0; j < 8; j++) printf("%02x", e->parent_span_id[j]);
            printf("\",\"resource_id\":");
            json_string(e->resource_id);
            printf(",\"resource_type\":");
            json_string(e->resource_type);
            printf(",\"payload\":%.*s}\n", (int)e->payload_json_len, e->payload_json);
            agentsight_free_event(events[i]);
        }
        fflush(stdout);
    }
}

/* One line per request and one JSON acknowledgement, interleaved with events.
 * A paused consumer never reads the eventfd. The producer and stats stay live. */
static void snapshot(AgentsightHandle *h)
{
    AgentsightStats s;
    check(h, agentsight_get_stats(h, &s, sizeof(s)));
    printf(",\"stats\":{\"state\":%u,\"target_pid\":%d,\"target_error\":%d",
           s.state, s.target_pid, s.target_error);
#define FIELD(name) printf(",\"" #name "\":%llu", (unsigned long long)s.name)
    FIELD(abi_version); FIELD(supported_counters); FIELD(target_state);
    FIELD(target_generation); FIELD(target_start_ticks); FIELD(adaptation_method);
    FIELD(discovery_scans); FIELD(discovery_errors); FIELD(attach_attempts);
    FIELD(attach_failures); FIELD(target_detaches); FIELD(received_records);
    FIELD(queued_events); FIELD(queued_bytes); FIELD(filtered_records);
    FIELD(invalid_records); FIELD(enqueued_events); FIELD(delivered_events);
    FIELD(queue_dropped_events); FIELD(output_dropped_records);
    FIELD(kernel_ring_dropped); FIELD(aggregate_overflow);
    FIELD(backend_errors); FIELD(backend_diagnostics);
#undef FIELD
    putchar('}');
}

static int control(AgentsightHandle *h)
{
    int fd = agentsight_get_eventfd(h);
    check(h, fd);
    struct pollfd fds[] = {{STDIN_FILENO, POLLIN, 0}, {fd, POLLIN, 0}};
    char line[4200];
    setvbuf(stdin, NULL, _IONBF, 0);
    printf("{\"op\":\"init\",\"pid\":%d,\"uid\":%u,\"abi\":%u}\n",
           (int)getpid(), (unsigned)geteuid(), agentsight_abi_version());
    fflush(stdout);
    for (;;) {
        int n = poll(fds, 2, 30000);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || (fds[0].revents & (POLLERR | POLLNVAL))) break;
        if (fds[1].revents & POLLIN) drain(h);
        if (!(fds[0].revents & (POLLIN | POLLHUP))) continue;
        if (!fgets(line, sizeof(line), stdin) || !strchr(line, '\n')) break;
        line[strcspn(line, "\n")] = 0;
        int rc = 0;
        char *arg = strchr(line, ' ');
        if (arg) *arg++ = 0;
        if (!strcmp(line, "set")) rc = agentsight_set_config(h, arg);
        else if (!strcmp(line, "start")) rc = agentsight_start(h);
        else if (!strcmp(line, "stop")) rc = agentsight_stop(h);
        else if (!strcmp(line, "pause")) fds[1].fd = -1;
        else if (!strcmp(line, "resume")) { fds[1].fd = fd; drain(h); }
        else if (!strcmp(line, "drain")) drain(h);
        else if (!strcmp(line, "quit")) break;
        else if (strcmp(line, "stats")) break;

        char error[4096] = {0};
        if (rc < 0) agentsight_get_last_error(h, error, sizeof(error));
        printf("{\"op\":\"%s\",\"rc\":%d,\"error\":", line, rc);
        json_string(error);
        snapshot(h);
        puts("}");
        fflush(stdout);
    }
    check(h, agentsight_stop(h));
    drain(h);
    printf("{\"op\":\"closed\"");
    snapshot(h);
    int rc = agentsight_free(h);
    printf(",\"rc\":%d}\n", rc);
    return rc != 0;
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    assert(AGENTSIGHT_ABI_VERSION == 5);
    assert(agentsight_abi_version() == AGENTSIGHT_ABI_VERSION);
    AgentsightHandle *h = NULL;
    check(h, agentsight_init(&h));
    if (!strcmp(argv[1], "--control")) return control(h);
    check(h, agentsight_set_config(h, argv[1]));
    check(h, agentsight_start(h));
    AgentsightHandle *second = NULL;
    check(second, agentsight_init(&second));
    check(second, agentsight_set_config(second, argv[1]));
    assert(agentsight_start(second) == -EBUSY);
    assert(agentsight_free(second) == 0);
    assert(agentsight_set_config(h, argv[1]) == -EBUSY);
    assert(agentsight_start(h) == 0);
    puts("STARTED"); fflush(stdout);
    struct pollfd fds[2] = {{ .fd = agentsight_get_eventfd(h), .events = POLLIN }, { .fd = STDIN_FILENO, .events = POLLIN }};
    uint32_t last_state = UINT32_MAX;
    uint64_t last_generation = UINT64_MAX;
    uint64_t last_scan = UINT64_MAX;
    for (;;) {
        AgentsightStats current;
        check(h, agentsight_get_stats(h, &current, sizeof(current)));
        if (last_scan != current.discovery_scans) {
            printf("{\"discovery_scans\":%llu}\n", (unsigned long long)current.discovery_scans);
            last_scan = current.discovery_scans;
            fflush(stdout);
        }
        if (current.target_state != last_state || current.target_generation != last_generation) {
            printf("{\"target_state\":%u,\"target_pid\":%d,\"generation\":%llu,\"adaptation\":%u,\"target_error\":%d}\n",
                current.target_state, current.target_pid, (unsigned long long)current.target_generation,
                current.adaptation_method, current.target_error);
            if (current.target_state == AGENTSIGHT_TARGET_READY) puts("READY");
            if (current.target_error) {
                char message[2048] = {0};
                agentsight_get_last_error(h, message, sizeof(message));
                printf("DIAGNOSTIC %s\n", message);
            }
            last_state = current.target_state;
            last_generation = current.target_generation;
            fflush(stdout);
        }
        int rc = poll(fds, 2, 100);
        if (rc < 0) continue;
        if (fds[1].revents & (POLLIN | POLLHUP)) {
            char command = 0;
            if (rc > 0) (void)read(STDIN_FILENO, &command, 1);
            check(h, agentsight_stop(h));
            drain(h);
            if (command == 'r') {
                check(h, agentsight_start(h));
                last_state = UINT32_MAX;
                puts("STARTED"); fflush(stdout);
                continue;
            }
            break;
        }
        if (fds[0].revents) drain(h);
    }
    AgentsightStats stats;
    check(h, agentsight_get_stats(h, &stats, sizeof(stats)));
    printf("{\"stats\":{\"received\":%llu,\"filtered\":%llu,\"enqueued\":%llu,\"delivered\":%llu,\"dropped\":%llu,\"invalid\":%llu,\"backend_errors\":%llu,\"kernel_ring_dropped\":%llu,\"output_dropped\":%llu,\"aggregate_overflow\":%llu}}\n",
           (unsigned long long)stats.received_records, (unsigned long long)stats.filtered_records,
           (unsigned long long)stats.enqueued_events,
           (unsigned long long)stats.delivered_events, (unsigned long long)stats.queue_dropped_events,
           (unsigned long long)stats.invalid_records, (unsigned long long)stats.backend_errors,
           (unsigned long long)stats.kernel_ring_dropped, (unsigned long long)stats.output_dropped_records,
           (unsigned long long)stats.aggregate_overflow);
    check(h, agentsight_free(h));
    return 0;
}
