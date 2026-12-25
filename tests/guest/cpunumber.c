// SPDX-License-Identifier: GPL-3.0-or-later

// The CPU a thread is told it runs on (TPIDR_EL0, here through libpthread): the system's
// libraries spread the threads over it and its cluster (malloc its locks), so threads that
// run together must not all get the same one, and none a CPU the system does not have.

#include <pthread.h>
#include <stdio.h>
#include <sys/sysctl.h>

enum { kThreads = 4 };

static void* ask(void* arg) {
  size_t* cpu = arg;
  if (pthread_cpu_number_np(cpu) != 0) *cpu = (size_t)-1;
  return NULL;
}

int main(void) {
  int ncpu = 0, bad = 0;
  size_t len = sizeof ncpu;
  if (sysctlbyname("hw.logicalcpu_max", &ncpu, &len, NULL, 0) != 0 || ncpu < 1) {
    printf("hw.logicalcpu_max: FAIL\n");
    return 1;
  }

  pthread_t threads[kThreads];
  size_t cpus[kThreads];
  for (int i = 0; i < kThreads; ++i) {
    if (pthread_create(&threads[i], NULL, ask, &cpus[i]) != 0) {
      printf("pthread_create: FAIL\n");
      return 1;
    }
  }
  int differ = 0;
  for (int i = 0; i < kThreads; ++i) {
    pthread_join(threads[i], NULL);
    if (cpus[i] >= (size_t)ncpu) bad = 1;
    if (cpus[i] != cpus[0]) differ = 1;
  }
  printf("threads on CPUs %zu %zu %zu %zu of %d\n", cpus[0], cpus[1], cpus[2], cpus[3], ncpu);
  if (ncpu > 1 && !differ) bad = 1;

  // A thread's number is its own as long as it runs: many reads agree.
  size_t first = 0, again = 0;
  ask(&first);
  if (first >= (size_t)ncpu) bad = 1;
  for (int i = 0; i < 100000; ++i) {
    ask(&again);
    if (again != first) bad = 1;
  }
  printf("%s\n", bad ? "FAIL" : "done");
  return bad;
}
