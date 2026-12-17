/*
 * Copyright (C) 2026 Keygraph, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License version 3
 * as published by the Free Software Foundation.
 */

/*
 * Minimal POSIX/Linux subreaper entrypoint for the worker container.
 * Enables PR_SET_CHILD_SUBREAPER (so reparented `bwrap` children are reaped both
 * as PID 1 without `docker run --init` and under `--init`), optionally drops
 * privileges to `--user <username>` directly in the forked child (without an
 * intermediate `su` supervisor or shell command string expansion), forwards
 * signals to the direct child while preserving `errno`, and drains zombies.
 */

#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t child_pid = 0;

static void forward_signal(int sig) {
  int saved_errno = errno;
  pid_t target = (pid_t)child_pid;
  if (target > 0) {
    kill(target, sig);
  }
  errno = saved_errno;
}

static void drain_zombies(void) {
  int saved_errno = errno;
  while (waitpid(-1, NULL, WNOHANG) > 0) {
  }
  errno = saved_errno;
}

int main(int argc, char **argv) {
  const char *run_as_user = NULL;
  int cmd_index = 1;

  while (cmd_index < argc) {
    if (strcmp(argv[cmd_index], "--") == 0) {
      cmd_index++;
      break;
    }
    if (strcmp(argv[cmd_index], "--user") == 0) {
      if (cmd_index + 1 >= argc || argv[cmd_index + 1][0] == '\0') {
        fprintf(stderr, "shannon-init: --user requires a non-empty username\n");
        return 2;
      }
      run_as_user = argv[cmd_index + 1];
      cmd_index += 2;
      continue;
    }
    break;
  }

  if (cmd_index >= argc) {
    fprintf(stderr, "usage: shannon-init [--user <username>] [--] <command> [args...]\n");
    return 2;
  }
  char **cmd_argv = &argv[cmd_index];

  /* Best-effort subreaper registration: keeps reaping orphaned descendants even
   * when launched under `docker run --init` as PID 2 rather than PID 1. */
  if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
    perror("shannon-init: prctl(PR_SET_CHILD_SUBREAPER)");
  }

  static const int forwarded_signals[] = {
    SIGTERM,
    SIGINT,
    SIGHUP,
    SIGQUIT,
    SIGUSR1,
    SIGUSR2,
  };
  const size_t num_signals = sizeof(forwarded_signals) / sizeof(forwarded_signals[0]);

  struct sigaction sa;
  sa.sa_handler = forward_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;

  sigset_t mask;
  sigset_t oldmask;
  sigemptyset(&mask);
  for (size_t i = 0; i < num_signals; i++) {
    sigaddset(&mask, forwarded_signals[i]);
    if (sigaction(forwarded_signals[i], &sa, NULL) != 0) {
      perror("shannon-init: sigaction");
      return 1;
    }
  }

  if (sigprocmask(SIG_BLOCK, &mask, &oldmask) != 0) {
    perror("shannon-init: sigprocmask");
    return 1;
  }

  pid_t pid = fork();
  if (pid < 0) {
    perror("shannon-init: fork");
    return 1;
  }

  if (pid == 0) {
    struct sigaction dfl;
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    dfl.sa_flags = 0;
    for (size_t i = 0; i < num_signals; i++) {
      sigaction(forwarded_signals[i], &dfl, NULL);
    }
    sigprocmask(SIG_SETMASK, &oldmask, NULL);

    if (run_as_user != NULL && geteuid() == 0) {
      errno = 0;
      struct passwd *pw = getpwnam(run_as_user);
      if (pw == NULL) {
        fprintf(stderr, "shannon-init: failed to look up user %s: %s\n", run_as_user, errno ? strerror(errno) : "not found");
        _exit(126);
      }
      if (initgroups(pw->pw_name, pw->pw_gid) != 0) {
        perror("shannon-init: initgroups");
        _exit(126);
      }
      if (setgid(pw->pw_gid) != 0) {
        perror("shannon-init: setgid");
        _exit(126);
      }
      if (setuid(pw->pw_uid) != 0) {
        perror("shannon-init: setuid");
        _exit(126);
      }
    }

    execvp(cmd_argv[0], cmd_argv);
    perror("shannon-init: execvp");
    _exit(errno == ENOENT ? 127 : 126);
  }

  child_pid = pid;
  if (sigprocmask(SIG_SETMASK, &oldmask, NULL) != 0) {
    perror("shannon-init: sigprocmask unblock");
  }

  int exit_code = 1;
  for (;;) {
    int status = 0;
    pid_t reaped = waitpid(-1, &status, 0);
    if (reaped < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == ECHILD) {
        break;
      }
      perror("shannon-init: waitpid");
      break;
    }
    if (reaped == pid) {
      child_pid = 0;
      if (WIFEXITED(status)) {
        exit_code = WEXITSTATUS(status);
      } else if (WIFSIGNALED(status)) {
        exit_code = 128 + WTERMSIG(status);
      }
      drain_zombies();
      break;
    }
  }

  return exit_code;
}
