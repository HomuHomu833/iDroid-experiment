// SPDX-License-Identifier: GPL-3.0-or-later

// macOS's System V shared memory and message queues, and the lists ipcs asks for (XNU
// bsd/kern/sysv_{shm,msg,sem,ipc}.c). An iPhone's kernel has none of it.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { kPage = 16384 };

static int bad;
static void check(const char* what, int ok) {
  printf("%-66s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

struct message {
  long type;
  char text[2048];
};

// struct IPCS_command (bsd/sys/ipcs.h)
struct command {
  int version, op, cursor, length;
  void* data;
};
static int ask(const char* name, int op, int* cursor, void* data, int length) {
  struct command c = {1, op, *cursor, length, data};
  size_t len = sizeof c;
  if (sysctlbyname(name, &c, &len, &c, sizeof c) != 0) return errno;
  *cursor = c.cursor;
  return 0;
}

static int attached(int id) {
  struct shmid_ds ds;
  return shmctl(id, IPC_STAT, &ds) == 0 ? ds.shm_nattch : -1;
}
static int child_status(pid_t pid) {
  int st = -1;
  waitpid(pid, &st, 0);
  return st;
}
static void nothing(int sig) { (void)sig; }

static int g_queue, g_sent, g_errno;
static void* send_more(void* arg) {
  struct message m = {.type = 7};
  g_errno = msgsnd(g_queue, &m, 100, 0) == 0 ? 0 : errno;
  __atomic_store_n(&g_sent, 1, __ATOMIC_RELEASE);
  return arg;
}
static void* wait_for_none(void* arg) {
  struct message m;
  g_errno = msgrcv(g_queue, &m, sizeof m.text, 99, 0) >= 0 ? 0 : errno;
  __atomic_store_n(&g_sent, 1, __ATOMIC_RELEASE);
  return arg;
}
static int fails(ssize_t r, int e) { return r == -1 && errno == e; }

static void shared_memory(void) {
  const time_t before = time(NULL);
  const int id = shmget(IPC_PRIVATE, 20000, IPC_CREAT | 0600);
  struct shmid_ds ds;
  memset(&ds, 0xff, sizeof ds);
  check("shmget, and what shmctl says of it",
        id >= 0 && shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_segsz == 20000 && ds.shm_cpid == getpid() &&
            ds.shm_nattch == 0 && ds.shm_perm.uid == geteuid() && (ds.shm_perm.mode & 0777) == 0600 &&
            ds.shm_ctime >= before && ds.shm_atime == 0 && sizeof ds == 76);
  char* a = shmat(id, NULL, 0);
  char* b = shmat(id, NULL, SHM_RDONLY);
  check("shmat twice, the same memory, zeroed", a != (char*)-1 && b != (char*)-1 && a != b && a[0] == 0 && a[32767] == 0);
  strcpy(a + 100, "shared");
  check("... that both show", strcmp(b + 100, "shared") == 0 && attached(id) == 2);
  check("... one of them never to be written", mprotect(b, kPage, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);

  pid_t pid = fork();
  if (pid == 0) {
    const int three = attached(id);
    strcpy(a + 200, "from the child");
    _exit(three == 4 && shmdt(b) == 0 && attached(id) == 3 ? 0 : 1);
  }
  check("a fork is attached to both", child_status(pid) == 0);
  check("... and lets go as it ends, its writing kept", attached(id) == 2 && strcmp(b + 200, "from the child") == 0);
  pid = fork();
  if (pid == 0) {
    execl("/bin/sh", "sh", "-c", "read x", (char*)NULL);
    _exit(1);
  }
  int left = 0;
  for (int i = 0; i < 200 && !left; i++) usleep(10000), left = attached(id) == 2;
  check("an exec lets go too", left);
  kill(pid, SIGKILL);
  child_status(pid);

  check("shmdt, of what shmat gave alone", shmdt(b) == 0 && fails(shmdt(b), EINVAL) && fails(shmdt(a + kPage), EINVAL));
  check("shmat where something is", fails((ssize_t)shmat(id, a, 0), ENOMEM));
  check("shmat off a page", fails((ssize_t)shmat(id, b + 1, 0), EINVAL));
  check("... and rounded down to one", shmat(id, b + 1, SHM_RND) == b && shmdt(b) == 0);

  char* held[8];
  int n = 0;
  while (n < 8 && (held[n] = shmat(id, NULL, 0)) != (char*)-1) n++;
  check("eight attachments a process", n == 7 && errno == EMFILE);
  while (n) shmdt(held[--n]);

  check("shmctl IPC_RMID", shmctl(id, IPC_RMID, NULL) == 0);
  check("... leaves it to those attached", strcmp(a + 100, "shared") == 0 && fails((ssize_t)shmat(id, NULL, 0), EINVAL));
  int cursor = 0;
  check("... and in ipcs's list", ask("kern.sysv.ipcs.shm", 2, &cursor, &ds, sizeof ds) == 0 && ds.shm_segsz == 20000 &&
                                      ds.shm_nattch == 1 && ds.shm_perm._key == IPC_PRIVATE);
  shmdt(a);
  cursor = 0;
  check("... until the last lets go", ask("kern.sysv.ipcs.shm", 2, &cursor, &ds, sizeof ds) == ENOENT);

  const key_t key = 0x51a1;
  check("no segment of a key", fails(shmget(key, 100, 0600), ENOENT));
  const int keyed = shmget(key, 100, IPC_CREAT | 0600);
  check("one made for a key is found by it",
        keyed >= 0 && shmget(key, 0, 0600) == keyed && shmget(key, 100, IPC_CREAT) == keyed);
  check("... not asked for alone, larger, or with more rights",
        fails(shmget(key, 100, IPC_CREAT | IPC_EXCL | 0600), EEXIST) && fails(shmget(key, 101, 0600), EINVAL) &&
            fails(shmget(key, 100, 0666), EACCES));
  check("no segment of no size, or past shmmax",
        fails(shmget(IPC_PRIVATE, 0, IPC_CREAT | 0600), EINVAL) &&
            fails(shmget(IPC_PRIVATE, 4 * 1024 * 1024 + 1, IPC_CREAT | 0600), EINVAL));
  ds.shm_perm.uid = 501, ds.shm_perm.gid = 20, ds.shm_perm.mode = 0640;
  struct shmid_ds now;
  if (geteuid() == 0) {
    check("IPC_SET gives it to another", shmctl(keyed, IPC_SET, &ds) == 0 && shmctl(keyed, IPC_STAT, &now) == 0 &&
                                             now.shm_perm.uid == 501 && (now.shm_perm.mode & 0777) == 0640);
    pid = fork();
    if (pid == 0) {
      setgid(12);
      setuid(502);
      _exit(fails(shmctl(keyed, IPC_STAT, &now), EACCES) && fails(shmctl(keyed, IPC_RMID, NULL), EPERM) &&
                    fails((ssize_t)shmat(keyed, NULL, SHM_RDONLY), EACCES)
                ? 0
                : 1);
    }
    check("... and a third may do nothing with it", child_status(pid) == 0);
  }
  shmctl(keyed, IPC_RMID, NULL);
  check("gone, its id is not another's", fails(shmctl(keyed, IPC_STAT, &now), EINVAL));

  int64_t limits[5], value = 0;
  cursor = 0;
  check("ipcs -M", ask("kern.sysv.ipcs.shm", 1, &cursor, limits, sizeof limits) == 0 && limits[0] == 4 * 1024 * 1024 &&
                       limits[1] == 1 && limits[2] == 32 && limits[3] == 8 && limits[4] == 1024);
  if (geteuid() == 0) {
    value = 8 * 1024 * 1024 + 1;
    check("shmmax is of whole pages", fails(sysctlbyname("kern.sysv.shmmax", NULL, NULL, &value, 8), EINVAL));
    value = 8 * 1024 * 1024;
    const int raised = sysctlbyname("kern.sysv.shmmax", NULL, NULL, &value, 8) == 0;
    const int large = shmget(IPC_PRIVATE, 5 * 1024 * 1024, IPC_CREAT | 0600);
    check("... and raised, allows more", raised && large >= 0 && shmctl(large, IPC_RMID, NULL) == 0);
    value = 64;
    check("shmmni is fixed once in use", fails(sysctlbyname("kern.sysv.shmmni", NULL, NULL, &value, 8), EPERM));
  }
}

static void message_queues(void) {
  static struct message m;
  g_queue = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
  struct msqid_ds ds;
  memset(&ds, 0xff, sizeof ds);
  check("msgget, and what msgctl says of it",
        g_queue >= 0 && msgctl(g_queue, IPC_STAT, &ds) == 0 && ds.msg_qnum == 0 && ds.msg_qbytes == 2048 &&
            ds.msg_lspid == 0 && ds.msg_perm.uid == geteuid() && sizeof ds == 116);
  for (int i = 1; i <= 4; i++) {
    m.type = i == 4 ? 1 : 4 - i;  // 3, 2, 1, 1
    snprintf(m.text, sizeof m.text, "message %d", i);
    if (msgsnd(g_queue, &m, 10, 0) != 0) check("msgsnd", 0);
  }
  check("four sent", msgctl(g_queue, IPC_STAT, &ds) == 0 && ds.msg_qnum == 4 && ds.msg_lspid == getpid() && ds.msg_stime);
  check("msgrcv of a type",
        msgrcv(g_queue, &m, sizeof m.text, 1, 0) == 10 && m.type == 1 && !strcmp(m.text, "message 3"));
  check("... of types up to one, the oldest",
        msgrcv(g_queue, &m, sizeof m.text, -2, 0) == 10 && !strcmp(m.text, "message 2"));
  check("... of any, too long for the buffer", fails(msgrcv(g_queue, &m, 4, 0, 0), E2BIG));
  memset(&m, 0, sizeof m);
  check("... or cut short", msgrcv(g_queue, &m, 4, 0, MSG_NOERROR) == 4 && m.type == 3 && !strcmp(m.text, "mess"));
  check("... of a type there is none of", fails(msgrcv(g_queue, &m, sizeof m.text, 5, IPC_NOWAIT), ENOMSG));
  check("a buffer that cannot be written loses the message",
        fails(msgrcv(g_queue, (void*)8, sizeof m.text, 0, 0), EFAULT) &&
            fails(msgrcv(g_queue, &m, sizeof m.text, 0, IPC_NOWAIT), ENOMSG));
  m.type = 0;
  check("a type of 0 is not sent", fails(msgsnd(g_queue, &m, 1, 0), EINVAL));
  m.type = 1;
  check("... nor more than a queue holds", fails(msgsnd(g_queue, &m, 2049, 0), EINVAL));

  // A full queue: a sender waits for room.
  check("an empty message, and a full queue", msgsnd(g_queue, &m, 0, 0) == 0 && msgsnd(g_queue, &m, 2048, 0) == 0 &&
                                                  fails(msgsnd(g_queue, &m, 1, IPC_NOWAIT), EAGAIN));
  pthread_t t;
  pthread_create(&t, NULL, send_more, NULL);
  usleep(100000);
  const int waited = !__atomic_load_n(&g_sent, __ATOMIC_ACQUIRE);
  check("... behind the one that waits, even one with room", fails(msgsnd(g_queue, &m, 0, IPC_NOWAIT), EAGAIN));
  check("... till one is received",
        msgrcv(g_queue, &m, sizeof m.text, 0, 0) == 0 && msgrcv(g_queue, &m, sizeof m.text, 0, 0) == 2048 &&
            pthread_join(t, NULL) == 0 && waited && g_errno == 0 && msgrcv(g_queue, &m, sizeof m.text, 7, 0) == 100);

  // Between processes, and a signal that ends a wait.
  pid_t pid = fork();
  if (pid == 0) {
    m.type = 42;
    strcpy(m.text, "hello");
    _exit(msgsnd(g_queue, &m, 6, 0) != 0);
  }
  check("a message from another process", msgrcv(g_queue, &m, sizeof m.text, 42, 0) == 6 && !strcmp(m.text, "hello"));
  child_status(pid);
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = nothing;
  sa.sa_flags = SA_RESTART;
  sigaction(SIGALRM, &sa, NULL);
  alarm(1);
  check("a signal ends a wait, SA_RESTART or not", fails(msgrcv(g_queue, &m, sizeof m.text, 0, 0), EINTR));

  int cursor = 0;
  struct msqid_ds one;
  check("ipcs -q lists it", ask("kern.sysv.ipcs.msg", 0x200, &cursor, &one, sizeof one) == 0 && cursor == 1 &&
                                one.msg_lrpid == getpid() &&
                                ask("kern.sysv.ipcs.msg", 0x200, &cursor, &one, sizeof one) == ENOENT);
  int info[6];
  cursor = 0;
  check("ipcs -Q", ask("kern.sysv.ipcs.msg", 0x100, &cursor, info, sizeof info) == 0 && info[0] == 16384 && info[1] == 40 &&
                       info[2] == 2048 && info[3] == 40 && info[4] == 8 && info[5] == 2048);
  check("... of another length is ERANGE", ask("kern.sysv.ipcs.msg", 0x100, &cursor, info, 20) == ERANGE);

  g_sent = 0;
  pthread_create(&t, NULL, wait_for_none, NULL);
  usleep(100000);
  check("IPC_RMID ends a wait with EIDRM", !g_sent && msgctl(g_queue, IPC_RMID, NULL) == 0 && pthread_join(t, NULL) == 0 &&
                                               g_errno == EIDRM && fails(msgsnd(g_queue, &m, 1, 0), EINVAL));
  int ids[41], made = 0;
  while (made < 41 && (ids[made] = msgget(IPC_PRIVATE, 0600)) >= 0) made++;
  check("forty queues", made == 40 && errno == ENOSPC);
  while (made) msgctl(ids[--made], IPC_RMID, NULL);
}

static void semaphores(void) {
  const int id = semget(IPC_PRIVATE, 3, IPC_CREAT | 0600);
  struct semid_ds ds;
  int cursor = 0, info[10];
  check("ipcs -s",
        id >= 0 && ask("kern.sysv.ipcs.sem", 0x20, &cursor, &ds, sizeof ds) == 0 && ds.sem_nsems == 3 && cursor == 1);
  check("... and no more", ask("kern.sysv.ipcs.sem", 0x20, &cursor, &ds, sizeof ds) == ENOENT);
  cursor = 0;
  check("ipcs -S", ask("kern.sysv.ipcs.sem", 0x10, &cursor, info, sizeof info) == 0 && info[1] == 32 && info[2] == 64 &&
                       info[5] == 5 && info[8] == 32767);
  semctl(id, 0, IPC_RMID);
}

int main(void) {
  int unused;
  size_t len = sizeof unused;
  if (sysctlbyname("kern.hibernatecount", &unused, &len, NULL, 0) == 0) {
    shared_memory();
    message_queues();
    semaphores();
  } else {
    int64_t v;
    len = sizeof v;
    check("an iPhone has no kern.sysv", fails(sysctlbyname("kern.sysv.shmmax", &v, &len, NULL, 0), ENOENT) &&
                                            fails(sysctlbyname("kern.sysv.ipcs.shm", &v, &len, NULL, 0), ENOENT));
  }
  if (bad) return printf("%d failed\n", bad), 1;
  printf("done\n");
  return 0;
}
