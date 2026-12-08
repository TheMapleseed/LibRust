/* Wrap a subprocess invocation with an ld.so invocation.
   Copyright (C) 2026 Free Software Foundation, Inc.
   This file is part of the GNU C Library.

   Purelibc harness copy: when wrapping with the system ld.so, also set
   PURELIBC_SELF_EXE so static-pie children report /proc/self/exe as that
   ld.so (glibc's ld.so re-execs static PIE, so the kernel exe path is the
   program — which would otherwise fail running_via_ldso()). */

#include <array_length.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <support/check.h>
#include <support/subprocess.h>
#include <support/support.h>
#include <unistd.h>

#define ELEMENT(s) s,
static const char *const rtld_prefix[] = { RTLD_PREFIX "--argv0" };
static const char *const run_program_env[] = { RUN_PROGRAM_ENV };
#undef ELEMENT

static char *const *
rewrite_argv (const char *path, char *const argv[], bool wrap)
{
  char *const substitute[] = { (char *) path, NULL};
  if (argv == NULL)
    argv = substitute;
  TEST_VERIFY (argv[0] != NULL);

  size_t length;
  for (length = 0; argv[length] != 0; ++length)
    ;
  length += array_length (rtld_prefix) + 1 + 1;

  char **result = xcalloc (length, sizeof (result));

  size_t inpos = 0;
  size_t outpos = 0;
  if (wrap)
    {
      for (size_t i = 0; i < array_length (rtld_prefix); ++i)
        {
          TEST_VERIFY (outpos < length);
          result[outpos++] = xstrdup (rtld_prefix[i]);
        }

      TEST_VERIFY (outpos < length);
      result[outpos++] = xstrdup (argv[0]);
      inpos = 1;

      TEST_VERIFY (outpos < length);
      result[outpos++] = xstrdup (path);
    }

  for (; argv[inpos] != NULL; ++inpos)
    {
      TEST_VERIFY (outpos < length);
      result[outpos++] = xstrdup (argv[inpos]);
    }

  TEST_VERIFY (outpos < length);
  return result;

}

static char *const *
rewrite_env (char *const envp[], const char *self_exe_override)
{
  if (envp == NULL)
    envp = environ;

  size_t length;
  for (length = 0; envp[length] != 0; ++length)
    ;
  length += array_length (run_program_env) + 1;
  if (self_exe_override != NULL)
    length += 1;

  bool copied[array_length (run_program_env)] = { false, };

  char **result = xcalloc (length, sizeof (result));
  size_t outpos = 0;
  for (size_t inpos = 0; envp[inpos] != NULL; ++inpos)
    {
      const char *to_copy = envp[inpos];
      const char *envp_assign = strchr (to_copy, '=');
      if (envp_assign != NULL)
        {
          size_t length_with_assign = envp_assign - to_copy + 1;
          if (self_exe_override != NULL
              && strncmp (to_copy, "PURELIBC_SELF_EXE=", length_with_assign) == 0)
            continue;
          for (size_t i = 0; i < array_length (run_program_env); ++i)
            {
              if (strncmp (to_copy, run_program_env[i], length_with_assign)
                  == 0 && !copied[i])
                {
                  to_copy = run_program_env[i];
                  copied[i] = true;
                  break;
                }
            }
        }
      TEST_VERIFY (outpos < length);
      result[outpos++] = xstrdup (to_copy);
    }

  for (size_t i = 0; i < array_length (run_program_env); ++i)
    {
      TEST_VERIFY (strchr (run_program_env[i], '=') != 0);
      if (!copied[i])
        {
          TEST_VERIFY (outpos < length);
          result[outpos++] = xstrdup (run_program_env[i]);
        }
    }

  if (self_exe_override != NULL)
    {
      TEST_VERIFY (outpos < length);
      result[outpos++] = xasprintf ("PURELIBC_SELF_EXE=%s", self_exe_override);
    }

  TEST_VERIFY (outpos < length);
  return result;
}

struct support_spawn_wrapped *
support_spawn_wrap (const char *path,
                    char *const argv[],
                    char *const envp[],
                    enum support_spawn_wrap_flags flags)
{
  if (flags != 0)
    TEST_COMPARE (flags, support_spawn_wrap_force);
  bool force = flags & support_spawn_wrap_force;
  bool wrap = force || !support_hardcoded_paths_in_test;

  struct support_spawn_wrapped *result = xmalloc (sizeof (*result));
  if (wrap)
    result->path = xstrdup (support_objdir_elf_ldso);
  else
    result->path = xstrdup (path);
  result->argv = rewrite_argv (path, argv, wrap);

  char *self_exe = NULL;
  if (wrap)
    {
      self_exe = realpath (support_objdir_elf_ldso, NULL);
      TEST_VERIFY_EXIT (self_exe != NULL);
    }
  result->envp = rewrite_env (envp, self_exe);
  free (self_exe);
  return result;
}

void
support_spawn_wrapped_free (struct support_spawn_wrapped *wrapped)
{
  free ((char *) wrapped->path);
  for (size_t i = 0; wrapped->argv[i] != NULL; ++i)
    free (wrapped->argv[i]);
  free ((char **) wrapped->argv);
  for (size_t i = 0; wrapped->envp[i] != NULL; ++i)
    free (wrapped->envp[i]);
  free ((char **) wrapped->envp);
  free (wrapped);
}
