#include "agentsight.h"
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    assert(argc == 2);
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    assert(library);
    const char *symbols[] = {
        "agentsight_init", "agentsight_set_config", "agentsight_start",
        "agentsight_stop", "agentsight_free", "agentsight_get_eventfd",
        "agentsight_poll_events", "agentsight_free_event", "agentsight_get_stats",
        "agentsight_get_last_error", "agentsight_abi_version"
    };
    for (unsigned i = 0; i < sizeof(symbols) / sizeof(symbols[0]); ++i)
        assert(dlsym(library, symbols[i]));
    assert(!dlsym(library, "agentsight_suspend"));
    assert(!dlsym(library, "bpf_object__open"));
    assert(!dlsym(library, "as_core_target_changed"));
    assert(!dlsym(library, "as_inspect_elf"));
    assert(AGENTSIGHT_ABI_VERSION == 5);
    assert(agentsight_abi_version() == AGENTSIGHT_ABI_VERSION);
    struct sigaction before, after;
    struct rlimit limit_before, limit_after;
    assert(sigaction(SIGINT, NULL, &before) == 0);
    assert(getrlimit(RLIMIT_MEMLOCK, &limit_before) == 0);
    for (int i = 0; i < 3; ++i) {
        AgentsightHandle *h = NULL;
        assert(agentsight_init(&h) == 0 && h);
        assert(agentsight_start(h) == -EINVAL);
        char message[512];
        assert(agentsight_get_last_error(h, message, sizeof(message)) == 0);
        assert(strstr(message, "set_config"));
        int fd = agentsight_get_eventfd(h);
        assert(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC));
        assert(fcntl(fd, F_GETFL) & O_NONBLOCK);
        char config_path[] = "/tmp/agentsight-api-config-XXXXXX";
        int config_fd = mkstemp(config_path);
        assert(config_fd >= 0);
        const char config[] = "{\"events\":{\"AGENTSIGHT_SELECT_FILE_OPEN\":[]},\"procfs_root\":\"/nonexistent-agentsight-test/proc\",\"discovery_interval_ms\":100}\n";
        assert(write(config_fd, config, sizeof(config) - 1) == (ssize_t)(sizeof(config) - 1));
        assert(close(config_fd) == 0);
        assert(agentsight_set_config(h, config_path) == 0);
        assert(agentsight_start(h) == 0);
        assert(agentsight_set_config(h, config_path) == -EBUSY);
        AgentsightStats stats;
        for (int attempt = 0; attempt < 200; ++attempt) {
            assert(agentsight_get_stats(h, &stats, sizeof(stats)) == 0);
            if (stats.target_state == AGENTSIGHT_TARGET_DEGRADED) break;
            usleep(10000);
        }
        assert(stats.state == AGENTSIGHT_STATE_RUNNING && stats.target_state == AGENTSIGHT_TARGET_DEGRADED);
        assert(stats.discovery_errors > 0 && stats.attach_attempts == 0);
        assert(agentsight_stop(h) == 0);
        pid_t child = fork();
        assert(child >= 0);
        if (child == 0) {
            AgentsightHandle *fresh = NULL;
            _exit(agentsight_get_eventfd(h) == -ECHILD &&
                  agentsight_init(&fresh) == -ECHILD && !fresh ? 0 : 1);
        }
        int status;
        assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        assert(agentsight_free(h) == 0);
        assert(unlink(config_path) == 0);
        assert(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    }
    assert(sigaction(SIGINT, NULL, &after) == 0);
    assert(before.sa_handler == after.sa_handler);
    assert(getrlimit(RLIMIT_MEMLOCK, &limit_after) == 0);
    assert(limit_before.rlim_cur == limit_after.rlim_cur && limit_before.rlim_max == limit_after.rlim_max);
    assert(dlclose(library) == 0);
    puts("C ABI/load/failure/cleanup/fork checks passed");
    return 0;
}
