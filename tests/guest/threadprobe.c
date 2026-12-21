// SPDX-License-Identifier: GPL-3.0-or-later

// A completed joinable worker still has a pthread_t. Applications poll for
// kernel-thread exit with signal zero before joining and committing a batch.
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <unistd.h>

static void* run(void* arg) {
  atomic_int* finish = arg;
  while (!atomic_load(finish)) usleep(1000);
  return arg;
}

int main(void) {
  if (pthread_kill(pthread_self(), 0)) return 1;
  for (int i = 0; i < 32; ++i) {
    atomic_int finish = 0;
    pthread_t thread;
    if (pthread_create(&thread, NULL, run, &finish)) return 1;
    int live = pthread_kill(thread, 0);
    atomic_store(&finish, 1);
    int after = 0;
    for (int j = 0; j < 2000 && !after; ++j) {
      after = pthread_kill(thread, 0);
      if (!after) usleep(1000);
    }
    void* result = NULL;
    if (pthread_join(thread, &result) || result != &finish) return 1;
    if (live || after != ESRCH) {
      printf("iteration %d: signal zero returned %d live, %d after exit\n", i, live, after);
      return 1;
    }
  }
  puts("done");
  return 0;
}
