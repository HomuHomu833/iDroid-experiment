// SPDX-License-Identifier: GPL-3.0-or-later

// kernel/cellular.cpp: the report of the phone's SIM cards. A reader gets the latest one it
// does not have, waits for the next and is woken by it; an invalid report changes nothing.
#include <cstdio>
#include <cstring>
#include <thread>
#include <unistd.h>

#include "../../kernel/cellular.h"
#include "../../kernel/shm.h"

using namespace idroid;

static int failures = 0;

static void check(bool ok, const char* what) {
  printf("%s: %s\n", what, ok ? "ok" : "FAILED");
  if (!ok) ++failures;
}

int main() {
  shm::init();
  cellular::init();
  cellular::Report got{};
  uint32_t n = 0;
  check(!cellular::wait(0, 0, &got, &n), "no report before the first");

  cellular::Report one{};
  one.sims[0] = {5, 3, 6, "Carrier"};
  cellular::report(one);
  check(cellular::wait(0, 0, &got, &n) && !memcmp(&got, &one, sizeof one), "the first report");
  const uint32_t first = n;
  check(!cellular::wait(first, 20, &got, &n), "none newer than the one the reader has");

  cellular::Report bad[] = {one, one, one, one};
  bad[0].sims[1].status = 1;
  bad[1].sims[0].bars = 5;
  bad[2].sims[0].type = 16;
  memset(bad[3].sims[1].carrier, 'x', sizeof bad[3].sims[1].carrier);
  for (const cellular::Report& r : bad) cellular::report(r);
  check(!cellular::wait(first, 0, &got, &n), "invalid reports are dropped");

  cellular::Report two = one;
  two.sims[1] = {2, 0, 0, "Other"};
  std::thread later([&] {
    usleep(50000);
    cellular::report(two);
  });
  check(cellular::wait(first, 5000, &got, &n) && n != first && !memcmp(&got, &two, sizeof two),
        "the next report wakes the reader");
  later.join();
  return failures ? 1 : 0;
}
