/* Lightweight test supervisor used when linking glibc tests to purelibc. */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "check.h"
#include "test-driver.h"

const char *test_dir = ".";
unsigned int test_verbose;

extern int support_failure_count(void);

static void alarm_handler(int sig) {
    (void)sig;
    puts("Timed out: killed the child process");
    _exit(1);
}

int support_test_main(int argc, char **argv, const struct test_config *config) {
    int i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0)
            test_verbose++;
        else if (strcmp(argv[i], "--direct") == 0) {
            /* run in-process */
            int status;
            if (config->test_function)
                status = config->test_function();
            else if (config->test_function_argv)
                status = config->test_function_argv(argc, argv);
            else
                status = 1;
            if (support_failure_count() > 0 && status == 0)
                status = 1;
            return status;
        }
    }

    {
        pid_t pid;
        int status = 0;
        int timeout = config->timeout > 0 ? config->timeout : DEFAULT_TIMEOUT;

        if (config->prepare_function)
            config->prepare_function(argc, argv);

        pid = fork();
        if (pid < 0) {
            perror("fork");
            return 1;
        }
        if (pid == 0) {
            int rc;
            if (config->test_function)
                rc = config->test_function();
            else if (config->test_function_argv)
                rc = config->test_function_argv(argc, argv);
            else
                rc = 1;
            if (support_failure_count() > 0 && rc == 0)
                rc = 1;
            _exit(rc & 0xff);
        }

        signal(SIGALRM, alarm_handler);
        alarm((unsigned)timeout);
        if (waitpid(pid, &status, 0) < 0) {
            perror("waitpid");
            return 1;
        }
        alarm(0);

        if (config->cleanup_function)
            config->cleanup_function();

        if (config->expected_signal) {
            if (WIFSIGNALED(status) && WTERMSIG(status) == config->expected_signal)
                return 0;
            printf("error: expected signal %d\n", config->expected_signal);
            return 1;
        }

        if (WIFEXITED(status)) {
            int code = WEXITSTATUS(status);
            if (config->expected_status)
                return code == config->expected_status ? 0 : 1;
            return code;
        }
        printf("error: child did not exit normally\n");
        return 1;
    }
}
