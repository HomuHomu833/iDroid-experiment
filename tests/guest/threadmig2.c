// SPDX-License-Identifier: GPL-3.0-or-later

// The last MIG routines as XNU answers them: thread_create, thread_suspend2 and thread_resume2
// (osfmk/kern/thread.c, thread_act.c), thread_convert_thread_state, the hardened exception
// handler of a task (ipc_tt.c), dyld's process-info notification ports (task.c),
// mach_port_space_info (ipc/mach_debug.c) and task_map_kcdata_object_64 (corpses/corpse.c).
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

// By their symbols: not every SDK declares these.
kern_return_t notify_register(mach_port_t, mach_port_t) __asm__("_task_dyld_process_info_notify_register");
kern_return_t notify_deregister(mach_port_t, mach_port_name_t) __asm__("_task_dyld_process_info_notify_deregister");
kern_return_t notify_get(mach_port_name_t*, natural_t*) __asm__("_task_dyld_process_info_notify_get");
kern_return_t register_hardened(mach_port_t, uint32_t, unsigned, int, int, mach_port_t) __asm__(
    "_task_register_hardened_exception_handler");
kern_return_t adopt_handler(mach_port_t, mach_port_t, unsigned, int, int) __asm__("_thread_adopt_exception_handler");
kern_return_t map_kcdata(mach_port_t, mach_port_t, uint64_t*, uint64_t*) __asm__("_task_map_kcdata_object_64");

static int bad;
static void check(const char* what, int ok) {
  printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static volatile uint64_t g_ticks;

__attribute__((noreturn, noinline)) static void ticker(void) {
  for (;;) ++g_ticks;
}

static int ticking(void) {
  uint64_t was = g_ticks;
  usleep(50000);
  return g_ticks != was;
}

static char g_stack[65536] __attribute__((aligned(16)));

static thread_act_t threads(void) {
  thread_act_t th = MACH_PORT_NULL;
  check("thread_create", thread_create(mach_task_self(), &th) == KERN_SUCCESS && th != MACH_PORT_NULL);
  check("thread_create: not a task", thread_create(mach_host_self(), &(thread_act_t){0}) != KERN_SUCCESS);
  uint32_t st[68] = {0};
  uint64_t pc = (uint64_t)(uintptr_t)ticker, sp = (uint64_t)(uintptr_t)(g_stack + sizeof g_stack);
#if __has_feature(ptrauth_calls)
  pc = (uint64_t)(uintptr_t)ptrauth_strip((void*)ticker, ptrauth_key_function_pointer);
#endif
  memcpy(&st[62], &sp, 8);
  memcpy(&st[64], &pc, 8);
  st[67] = 1;  // __DARWIN_ARM_THREAD_STATE64_FLAGS_NO_PTRAUTH
  check("thread_set_state of the new thread", thread_set_state(th, 6, st, 68) == KERN_SUCCESS);
  uint32_t got[68] = {0};
  mach_msg_type_number_t n = 68;
  check("thread_get_state gives it back", thread_get_state(th, 6, got, &n) == KERN_SUCCESS && n == 68 &&
                                              !memcmp(&got[62], &sp, 8) && !memcmp(&got[64], &pc, 8));
  check("it is suspended", !ticking());
  check("thread_resume starts it", thread_resume(th) == KERN_SUCCESS && ticking());
  check("it was suspended once", thread_resume(th) == KERN_FAILURE);
  return th;
}

static void tokens(thread_act_t th) {
  mach_port_t t1 = 0, t2 = 0, t3 = 0;
  check("thread_suspend2", thread_suspend2(th, &t1) == KERN_SUCCESS && t1 && !ticking());
  natural_t type = 0;
  mach_vm_address_t addr = 0;
  check("the token is an IKOT_THREAD_RESUME port",
        mach_port_kobject(mach_task_self(), t1, &type, &addr) == KERN_SUCCESS && type == 54);
  check("thread_resume cannot undo it", thread_resume(th) == KERN_FAILURE && !ticking());
  check("a second token, the same port", thread_suspend2(th, &t2) == KERN_SUCCESS && t2 == t1);
  check("thread_resume2 takes one back", thread_resume2(t1) == KERN_SUCCESS && !ticking());
  check("and the last one", thread_resume2(t2) == KERN_SUCCESS && ticking());
  check("which consumed the token", thread_resume2(t2) != KERN_SUCCESS);
  check("two suspensions again", thread_suspend2(th, &t1) == KERN_SUCCESS && thread_suspend2(th, &t3) == KERN_SUCCESS);
  check("letting one right go changes nothing", mach_port_deallocate(mach_task_self(), t1) == KERN_SUCCESS && !ticking());
  check("letting the last go resumes it", mach_port_deallocate(mach_task_self(), t3) == KERN_SUCCESS && ticking());
  check("beside thread_suspend", thread_suspend(th) == KERN_SUCCESS && thread_suspend2(th, &t1) == KERN_SUCCESS &&
                                     mach_port_deallocate(mach_task_self(), t1) == KERN_SUCCESS && !ticking());
  check("which thread_resume ends", thread_resume(th) == KERN_SUCCESS && ticking());
}

static void convert(thread_act_t th) {
  uint32_t in[68], out[68] = {0};
  for (int i = 0; i < 68; ++i) in[i] = 0x100u + (uint32_t)i;
  in[67] = 1;
  mach_msg_type_number_t n = 68;
  check("thread_convert_thread_state", thread_convert_thread_state(th, 2, 6, in, 68, out, &n) == KERN_SUCCESS && n == 68 &&
                                           !memcmp(in, out, sizeof in));
  n = 68;
  check("no such direction", thread_convert_thread_state(th, 3, 6, in, 68, out, &n) == KERN_INVALID_ARGUMENT);
  n = 67;
  check("no room", thread_convert_thread_state(th, 1, 6, in, 68, out, &n) == 52 /*KERN_INSUFFICIENT_BUFFER_SIZE*/);
}

static uint32_t* notify_word(void) {
  struct task_dyld_info di;
  mach_msg_type_number_t n = TASK_DYLD_INFO_COUNT;
  if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&di, &n)) return 0;
  return (uint32_t*)(uintptr_t)(di.all_image_info_addr + 200);  // notifyMachPorts
}

static void notifications(void) {
  volatile uint32_t* word = notify_word();
  mach_port_t p[9];
  int made = 1;
  for (int i = 0; i < 9; ++i) made &= !mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p[i]);
  mach_port_name_t names[8] = {0};
  natural_t n = 8;
  check("no dyld notification port yet", made && word && notify_get(names, &n) == KERN_SUCCESS && n == 0 && *word == 0);
  check("task_dyld_process_info_notify_register", notify_register(mach_task_self(), p[0]) == KERN_SUCCESS);
  check("dyld_all_image_infos shows it", *word == 0x49414E46);
  check("registered already", notify_register(mach_task_self(), p[0]) == KERN_RIGHT_EXISTS);
  check("no port", notify_register(mach_task_self(), MACH_PORT_NULL) == KERN_INVALID_RIGHT);
  n = 8;
  check("task_dyld_process_info_notify_get", notify_get(names, &n) == KERN_SUCCESS && n == 1 && names[0] == p[0]);
  n = 0;
  check("get: no room", notify_get(names, &n) == KERN_NO_SPACE);
  int ok = 1;
  for (int i = 1; i < 8; ++i) ok &= notify_register(mach_task_self(), p[i]) == KERN_SUCCESS;
  check("eight of them", ok && notify_register(mach_task_self(), p[8]) == KERN_NO_SPACE);
  check("a dead one makes room", mach_port_mod_refs(mach_task_self(), p[1], MACH_PORT_RIGHT_RECEIVE, -1) == KERN_SUCCESS &&
                                     notify_register(mach_task_self(), p[8]) == KERN_SUCCESS);
  check("deregister: no name", notify_deregister(mach_task_self(), MACH_PORT_NULL) == KERN_INVALID_NAME);
  check("deregister: no receive right", notify_deregister(mach_task_self(), mach_task_self()) == KERN_INVALID_RIGHT);
  ok = notify_deregister(mach_task_self(), p[0]) == KERN_SUCCESS;
  check("deregister", ok && *word == 0x49414E46);
  check("deregister twice", notify_deregister(mach_task_self(), p[0]) == KERN_FAILURE);
  for (int i = 2; i < 9; ++i) ok &= notify_deregister(mach_task_self(), p[i]) == KERN_SUCCESS;
  check("the last one clears dyld_all_image_infos", ok && *word == 0);
  // In another task.
  pid_t child = fork();
  if (!child) {
    for (;;) pause();
  }
  mach_port_t task = 0;
  if (task_for_pid(mach_task_self(), child, &task) == KERN_SUCCESS) {
    check("register in another task", notify_register(task, p[0]) == KERN_SUCCESS && *word == 0);
    uint32_t theirs = 0;
    mach_vm_size_t got = 0;
    check("its dyld_all_image_infos shows it",
          mach_vm_read_overwrite(task, (uintptr_t)word, 4, (uintptr_t)&theirs, &got) == KERN_SUCCESS && theirs == 0x49414E46);
    check("deregister there", notify_deregister(task, p[0]) == KERN_SUCCESS);
  } else {
    printf("(task_for_pid of the child refused: other task not tested)\n");
  }
  kill(child, 9);
  waitpid(child, 0, 0);
}

static void space(void) {
  mach_port_t port = 0;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
  mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
  mach_port_t prev = 0;
  mach_port_request_notification(mach_task_self(), port, MACH_NOTIFY_DEAD_NAME, 0, port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
  ipc_info_space_t info;
  ipc_info_name_array_t table = 0;
  ipc_info_tree_name_array_t tree = 0;
  mach_msg_type_number_t count = 0, trees = 9;
  kern_return_t kr = mach_port_space_info(mach_task_self(), &info, &table, &count, &tree, &trees);
  check("mach_port_space_info", kr == KERN_SUCCESS && info.iis_genno_mask == 0xff && info.iis_table_size == count &&
                                    count >= 64 && trees == 0);
  if (kr) return;
  check("entry 0 is its generation bits", table[0].iin_name == 0xff && table[0].iin_type == 0);
  const ipc_info_name_t* e = &table[port >> 8];
  check("a port's entry", (port >> 8) < count && e->iin_name == port && e->iin_urefs == 1 && e->iin_object &&
                              e->iin_type == (MACH_PORT_TYPE_SEND_RECEIVE | MACH_PORT_TYPE_DNREQUEST));
  mach_port_type_t type = 0;
  check("mach_port_type says the same", mach_port_type(mach_task_self(), port, &type) == KERN_SUCCESS && type == e->iin_type);
  mach_vm_deallocate(mach_task_self(), (uintptr_t)table, count * sizeof *table);
  check("not a space", mach_port_space_info(mach_host_self(), &info, &table, &count, &tree, &trees) == KERN_INVALID_ARGUMENT);
}

static void hardened(thread_act_t th) {
  const unsigned mask = EXC_MASK_BAD_ACCESS | EXC_MASK_BREAKPOINT;
  const int beh = (int)(EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES);
  mach_port_options_t opts;
  memset(&opts, 0, sizeof opts);
  opts.flags = 0x8000 /*MPO_EXCEPTION_PORT*/ | MPO_INSERT_SEND_RIGHT;
  mach_port_t exc = 0, plain = 0;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &plain);
  mach_port_insert_right(mach_task_self(), plain, plain, MACH_MSG_TYPE_MAKE_SEND);
  check("an exception port", mach_port_construct(mach_task_self(), &opts, 0, &exc) == KERN_SUCCESS);
  check("adopt before register", adopt_handler(th, exc, mask, beh, 6) == KERN_DENIED);
  check("register: not an exception port", register_hardened(mach_task_self(), 0, mask, beh, 6, plain) == KERN_INVALID_ARGUMENT);
  check("register: no such exception", register_hardened(mach_task_self(), 0, 1u << 20, beh, 6, exc) == KERN_INVALID_ARGUMENT);
  check("register: no such flavor", register_hardened(mach_task_self(), 0, mask, beh, 99, exc) == KERN_INVALID_ARGUMENT);
  check("task_register_hardened_exception_handler", register_hardened(mach_task_self(), 0, mask, beh, 6, exc) == KERN_SUCCESS);
  check("only once", register_hardened(mach_task_self(), 0, mask, beh, 6, exc) == KERN_INVALID_ARGUMENT);
  check("adopt: another port", adopt_handler(th, plain, mask, beh, 6) == KERN_DENIED);
  check("adopt: an exception not allowed", adopt_handler(th, exc, EXC_MASK_SOFTWARE, beh, 6) == KERN_DENIED);
  check("thread_adopt_exception_handler", adopt_handler(th, exc, EXC_MASK_BREAKPOINT, beh, 6) == KERN_SUCCESS);
  exception_mask_t masks[EXC_TYPES_COUNT];
  mach_port_t ports[EXC_TYPES_COUNT];
  exception_behavior_t behs[EXC_TYPES_COUNT];
  thread_state_flavor_t flavors[EXC_TYPES_COUNT];
  mach_msg_type_number_t n = EXC_TYPES_COUNT;
  check("the thread has it", thread_get_exception_ports(th, EXC_MASK_BREAKPOINT, masks, &n, ports, behs, flavors) == KERN_SUCCESS &&
                                 n == 1 && ports[0] == exc && behs[0] == beh && flavors[0] == 6);
  check("a state flavor that is none",
        thread_set_exception_ports(th, EXC_MASK_SOFTWARE, plain, beh, 99) == KERN_INVALID_ARGUMENT);
}

int main(void) {
  thread_act_t th = threads();
  tokens(th);
  convert(th);
  notifications();
  space();
  hardened(th);
  uint64_t addr = 0, size = 0;
  check("task_map_kcdata_object_64: no such object", map_kcdata(mach_task_self(), MACH_PORT_NULL, &addr, &size) == KERN_INVALID_ARGUMENT);
  check("thread_terminate ends it", thread_terminate(th) == KERN_SUCCESS && !ticking());
  printf(bad ? "threadmig2: %d FAILED\n" : "threadmig2: all ok\n", bad);
  if (!bad) puts("done");  // scripts/test-guest.sh looks for it
  return bad != 0;
}
