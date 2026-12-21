// SPDX-License-Identifier: GPL-3.0-or-later

#include <poll.h>
#include <sys/event.h>
#include <sys/select.h>

#include "abi.h"

static void trigger(const char* key, int initial, int update) {
  int q = kqueue();
  struct timespec now = {0};
  struct kevent ev;
  EV_SET(&ev, 1, EVFILT_USER, EV_ADD | initial, 0, 0, NULL);
  int add = kevent(q, &ev, 1, NULL, 0, &now);
  EV_SET(&ev, 1, EVFILT_USER, EV_ADD | update, NOTE_TRIGGER, 0, NULL);
  int change = kevent(q, &ev, 1, NULL, 0, &now);
  int first = kevent(q, NULL, 0, &ev, 1, &now);
  int second = kevent(q, NULL, 0, &ev, 1, &now);
  REC(key, "add %d update %d reads %d %d", add, change, first, second);
  close(q);
}

static void readiness(const char* key, int q) {
  struct pollfd p = {.fd = q, .events = POLLIN};
  int n = poll(&p, 1, 0);
  fd_set fds;
  FD_ZERO(&fds);
  FD_SET(q, &fds);
  struct timeval now = {0};
  int r = select(q + 1, &fds, NULL, NULL, &now);
  REC(key, "poll %d readable %d select %d", n, !!(p.revents & POLLIN), r);
}

static void queue_readiness(void) {
  int q = kqueue(), alias = dup(q);
  if (q < 0 || alias < 0 || alias >= FD_SETSIZE) return;
  struct kevent ev[2];
  struct timespec now = {0};
  EV_SET(&ev[0], 1, EVFILT_USER, EV_ADD | EV_CLEAR, NOTE_TRIGGER, 0, NULL);
  EV_SET(&ev[1], 2, EVFILT_USER, EV_ADD | EV_CLEAR, NOTE_TRIGGER, 0, NULL);
  REC("trigger two", "%d", kevent(q, ev, 2, NULL, 0, &now));
  readiness("pending", alias);
  REC("first", "%d", kevent(q, NULL, 0, ev, 1, &now));
  close(q);
  readiness("partial batch", alias);
  REC("second", "%d", kevent(alias, NULL, 0, ev, 1, &now));
  readiness("drained", alias);

  EV_SET(ev, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  REC("retrigger", "%d", kevent(alias, ev, 1, NULL, 0, &now));
  readiness("reactivated", alias);
  EV_SET(ev, 1, EVFILT_USER, EV_DISABLE, 0, 0, NULL);
  REC("disable", "%d", kevent(alias, ev, 1, NULL, 0, &now));
  readiness("disabled", alias);
  EV_SET(ev, 1, EVFILT_USER, EV_ENABLE, 0, 0, NULL);
  REC("enable", "%d", kevent(alias, ev, 1, NULL, 0, &now));
  readiness("enabled", alias);
  EV_SET(ev, 1, EVFILT_USER, EV_DELETE, 0, 0, NULL);
  REC("delete", "%d", kevent(alias, ev, 1, NULL, 0, &now));
  readiness("deleted", alias);
  EV_SET(ev, 3, EVFILT_USER, EV_ADD, NOTE_TRIGGER, 0, NULL);
  REC("level delivery", "%d", kevent(alias, ev, 1, ev, 1, &now));
  readiness("still active", alias);
  close(alias);
}

static void nested_readiness(void) {
  int inner = kqueue(), outer = kqueue();
  struct timespec wait = {.tv_sec = 1};
  struct kevent ev;
  EV_SET(&ev, inner, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
  REC("watch inner", "%d", kevent(outer, &ev, 1, NULL, 0, NULL));
  // Consume each observer notification without draining the inner queue.
  for (int i = 1; i <= 2; ++i) {
    EV_SET(&ev, i, EVFILT_USER, EV_ADD | EV_CLEAR, NOTE_TRIGGER, 0, NULL);
    int change = kevent(inner, &ev, 1, NULL, 0, NULL);
    int n = kevent(outer, NULL, 0, &ev, 1, &wait);
    REC(i == 1 ? "first edge" : "second edge", "change %d events %d", change, n);
  }
  struct kevent pending[2];
  REC("drain inner", "%d", kevent(inner, NULL, 0, pending, 2, &wait));
  EV_SET(&ev, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  REC("refill inner", "%d", kevent(inner, &ev, 1, NULL, 0, NULL));
  REC("refill edge", "%d", kevent(outer, NULL, 0, &ev, 1, &wait));
  close(outer);
  close(inner);
}

int main(void) {
  trigger("clear on registration", EV_CLEAR, 0);
  trigger("clear on update", 0, EV_CLEAR);
  trigger("both", EV_CLEAR, EV_CLEAR);
  trigger("neither", 0, 0);
  queue_readiness();
  nested_readiness();
  ABI_END();
  return 0;
}
