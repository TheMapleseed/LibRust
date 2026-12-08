/* Minimal /bin/sh stand-in for glibc tests-container (tst-system, …).
 *
 * Mirrors support/shell-container.c's error format and the builtins that
 * suite exercises, built against purelibc without glibc-private helpers. */
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_ARG_COUNT 100

static int
true_func (char **argv)
{
  (void) argv;
  return 0;
}

static int
echo_func (char **argv)
{
  int i;
  for (i = 0; argv[i]; i++)
    {
      if (i > 0)
	putchar (' ');
      fputs (argv[i], stdout);
    }
  putchar ('\n');
  return 0;
}

static int
exit_func (char **argv)
{
  int exit_val = 0;
  if (argv[0] != NULL)
    exit_val = atoi (argv[0]) & 0xff;
  exit (exit_val);
  return 0;
}

static int
kill_func (char **argv)
{
  int i;
  for (i = 0; argv[i]; i++)
    {
      pid_t pid;
      if (strcmp (argv[i], "$$") == 0)
	pid = getpid ();
      else
	pid = (pid_t) atoi (argv[i]);
      kill (pid, SIGTERM);
    }
  return 0;
}

static int
sleep_func (char **argv)
{
  if (argv[0] == NULL)
    {
      fprintf (stderr, "sleep: missing operand\n");
      return 1;
    }
  {
    char *endptr = NULL;
    double sec = strtod (argv[0], &endptr);
    if (endptr == argv[0] || errno == ERANGE || sec < 0)
      {
	fprintf (stderr, "sleep: invalid time interval '%s'\n", argv[0]);
	return 1;
      }
    if (sec > 0)
      {
	unsigned int whole = (unsigned int) sec;
	if (whole > 0)
	  sleep (whole);
      }
  }
  return 0;
}

static struct
{
  const char *name;
  int (*func) (char **argv);
} builtin_funcs[] = {
  { "true", true_func },
  { "echo", echo_func },
  { "exit", exit_func },
  { "kill", kill_func },
  { "sleep", sleep_func },
  { NULL, NULL }
};

static void
run_command_array (char **argv)
{
  int i;
  pid_t pid;
  int status;
  int (*builtin_func) (char **args) = NULL;

  if (argv[0] == NULL)
    return;

  for (i = 0; builtin_funcs[i].name != NULL; i++)
    if (strcmp (argv[0], builtin_funcs[i].name) == 0)
      builtin_func = builtin_funcs[i].func;

  pid = fork ();
  if (pid < 0)
    {
      fprintf (stderr, "sh: fork failed\n");
      exit (1);
    }

  if (pid == 0)
    {
      if (builtin_func != NULL)
	exit (builtin_func (argv + 1));
      execvp (argv[0], argv);
      /* Exact format asserted by stdlib/tst-system.c.  */
      fprintf (stderr, "sh: execing %s failed: %s", argv[0], strerror (errno));
      exit (127);
    }

  waitpid (pid, &status, 0);
  if (WIFEXITED (status))
    {
      int rv = WEXITSTATUS (status);
      if (rv)
	exit (rv);
    }
  else if (WIFSIGNALED (status))
    raise (WTERMSIG (status));
  else
    exit (1);
}

static void
run_command_string (const char *cmdline)
{
  char *args[MAX_ARG_COUNT + 1];
  char *buf;
  int ap = 0;
  size_t len;

  while (*cmdline && isspace ((unsigned char) *cmdline))
    cmdline++;
  if (*cmdline == 0)
    return;

  len = strlen (cmdline);
  buf = strdup (cmdline);
  if (buf == NULL)
    {
      fprintf (stderr, "sh: out of memory\n");
      exit (1);
    }

  {
    char *p = buf;
    while (ap < MAX_ARG_COUNT && *p)
      {
	while (*p && isspace ((unsigned char) *p))
	  p++;
	if (*p == 0)
	  break;
	args[ap++] = p;
	while (*p && !isspace ((unsigned char) *p))
	  p++;
	if (*p)
	  *p++ = 0;
      }
  }
  args[ap] = NULL;
  run_command_array (args);
  free (buf);
  (void) len;
}

int
main (int argc, char **argv)
{
  if (argc >= 3 && strcmp (argv[1], "-c") == 0)
    {
      const char *cmd = argv[2];
      if (strcmp (cmd, "--") == 0 && argc >= 4)
	cmd = argv[3];
      run_command_string (cmd);
      return 0;
    }
  fprintf (stderr, "sh: usage: sh -c command\n");
  return 2;
}
