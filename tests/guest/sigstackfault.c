// SPDX-License-Identifier: GPL-3.0-or-later
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static void exit_handler(int s) {
  (void)s;
  _exit(42);
}

static int run_child(void (*fn)(void)) {
  pid_t pid = fork();
  if (pid < 0) {
    perror("fork");
    exit(1);
  }
  if (pid == 0) {
    fn();
    _exit(99);
  }
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) {
    perror("waitpid");
    exit(1);
  }
  return status;
}

static void setup_altstack(int prot) {
  const size_t size = 65536;
  void *alt = mmap(NULL, size, prot, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (alt == MAP_FAILED) _exit(90);
  stack_t ss = {0};
  ss.ss_sp = alt;
  ss.ss_size = size;
  ss.ss_flags = 0;
  if (sigaltstack(&ss, NULL) != 0) _exit(91);
}

static void case_prot_none_sigusr1(void) {
  setup_altstack(PROT_NONE);
  struct sigaction sa = {0};
  sa.sa_handler = exit_handler;
  sa.sa_flags = SA_ONSTACK;
  if (sigaction(SIGUSR1, &sa, NULL) != 0) _exit(92);
  if (kill(getpid(), SIGUSR1) != 0) _exit(93);
}

static void case_prot_read_sigusr1(void) {
  setup_altstack(PROT_READ);
  struct sigaction sa = {0};
  sa.sa_handler = exit_handler;
  sa.sa_flags = SA_ONSTACK;
  if (sigaction(SIGUSR1, &sa, NULL) != 0) _exit(92);
  if (kill(getpid(), SIGUSR1) != 0) _exit(93);
}

static void case_prot_none_sigsegv(void) {
  setup_altstack(PROT_NONE);
  struct sigaction sa = {0};
  sa.sa_handler = exit_handler;
  sa.sa_flags = SA_ONSTACK;
  if (sigaction(SIGSEGV, &sa, NULL) != 0) _exit(92);
  volatile int *p = NULL;
  *p = 1;
}

static void case_rw_sigusr1_blocks_sigsegv(void) {
  setup_altstack(PROT_READ | PROT_WRITE);
  struct sigaction sa = {0};
  sa.sa_handler = exit_handler;
  sa.sa_flags = SA_ONSTACK;
  sigemptyset(&sa.sa_mask);
  sigaddset(&sa.sa_mask, SIGSEGV);
  if (sigaction(SIGUSR1, &sa, NULL) != 0) _exit(92);
  if (kill(getpid(), SIGUSR1) != 0) _exit(93);
}

static void case_prot_none_sigusr1_blocks_segv_and_ill(void) {
  setup_altstack(PROT_NONE);
  struct sigaction sa = {0};
  sa.sa_handler = exit_handler;
  sa.sa_flags = SA_ONSTACK;
  sigemptyset(&sa.sa_mask);
  sigaddset(&sa.sa_mask, SIGSEGV);
  sigaddset(&sa.sa_mask, SIGILL);
  if (sigaction(SIGUSR1, &sa, NULL) != 0) _exit(92);
  if (kill(getpid(), SIGUSR1) != 0) _exit(93);
}

static void case_bad_fp_crash(void) {
  void *bad = mmap(NULL, 16384, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (bad == MAP_FAILED) _exit(90);
  uint64_t bad_fp = (uint64_t)(uintptr_t)bad;
#if defined(__aarch64__)
  __asm__ volatile(
      "mov x29, %0\n"
      "brk #0\n"
      :
      : "r"(bad_fp)
      : "memory");
#else
  (void)bad_fp;
  if (kill(getpid(), SIGTRAP) != 0) _exit(93);
#endif
}

static int expect_signal(const char *name, void (*fn)(void), int sig1, int sig2) {
  int st = run_child(fn);
  if (WIFSIGNALED(st) && (WTERMSIG(st) == sig1 || WTERMSIG(st) == sig2)) return 0;
  if (WIFSIGNALED(st))
    fprintf(stderr, "FAIL %s: signaled %d (expected %d%s)\n", name, WTERMSIG(st), sig1,
            sig2 != sig1 ? " or BUS" : "");
  else if (WIFEXITED(st))
    fprintf(stderr, "FAIL %s: exited %d (expected signal %d)\n", name, WEXITSTATUS(st), sig1);
  else
    fprintf(stderr, "FAIL %s: unexpected status %d\n", name, st);
  return 1;
}

static int expect_exit(const char *name, void (*fn)(void), int code) {
  int st = run_child(fn);
  if (WIFEXITED(st) && WEXITSTATUS(st) == code) return 0;
  if (WIFSIGNALED(st))
    fprintf(stderr, "FAIL %s: signaled %d (expected exit %d)\n", name, WTERMSIG(st), code);
  else if (WIFEXITED(st))
    fprintf(stderr, "FAIL %s: exited %d (expected exit %d)\n", name, WEXITSTATUS(st), code);
  else
    fprintf(stderr, "FAIL %s: unexpected status %d\n", name, st);
  return 1;
}

int main(void) {
  int fails = 0;
  fails += expect_signal("prot_none_sigusr1", case_prot_none_sigusr1, SIGILL, SIGILL);
  fails += expect_signal("prot_read_sigusr1", case_prot_read_sigusr1, SIGILL, SIGILL);
  fails += expect_signal("prot_none_sigsegv", case_prot_none_sigsegv, SIGILL, SIGILL);
  fails += expect_exit("rw_sigusr1_blocks_sigsegv", case_rw_sigusr1_blocks_sigsegv, 42);
  fails += expect_signal("prot_none_sigusr1_blocks_segv_and_ill",
                         case_prot_none_sigusr1_blocks_segv_and_ill, SIGILL, SIGILL);
  fails += expect_signal("bad_fp_crash", case_bad_fp_crash, SIGTRAP, SIGTRAP);
  if (fails) return 1;
  puts("done");
  return 0;
}
