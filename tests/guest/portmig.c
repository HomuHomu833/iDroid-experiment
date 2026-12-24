// SPDX-License-Identifier: GPL-3.0-or-later

// Port space routines as XNU answers them (osfmk/ipc/mach_port.c, mach_debug.c):
// mach_port_allocate_name, _qos and _full, set_mscount, set_seqno, get_srights,
// dnrequest_info, task_set_port_space, guard_with_flags, swap_guard, get_set_status,
// kobject, kobject_description, get_service_port_info and special_reply_port_reset_link.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// Names XNU makes have generation 3 in their low byte first; these indexes are high enough
// that nothing has taken them yet.
#define NAME_A 0x7f03u
#define NAME_B 0x7e03u
#define NAME_C 0x7d03u

static int status(mach_port_t name, mach_port_status_t* st) {
  mach_msg_type_number_t count = MACH_PORT_RECEIVE_STATUS_COUNT;
  return mach_port_get_attributes(mach_task_self(), name, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)st, &count);
}

// A MIG request of inline arguments to `port`; the reply's return code.
static kern_return_t raw_call(mach_port_t port, int id, const void* args, unsigned len) {
  union {  // mach_msg receives the reply over the request
    struct {
      mach_msg_header_t h;
      NDR_record_t ndr;
      char args[32];
    } rq;
    struct {
      mach_msg_header_t h;
      NDR_record_t ndr;
      int32_t kr;
      char data[64];
    } rp;
  } m;
  memset(&m, 0, sizeof m);
  m.rq.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
  m.rq.h.msgh_size = (unsigned)(sizeof m.rq.h + sizeof m.rq.ndr + len);
  m.rq.h.msgh_remote_port = port;
  m.rq.h.msgh_local_port = mig_get_reply_port();
  m.rq.h.msgh_id = id;
  m.rq.ndr = NDR_record;
  memcpy(m.rq.args, args, len);
  kern_return_t kr = mach_msg(&m.rq.h, MACH_SEND_MSG | MACH_RCV_MSG, m.rq.h.msgh_size, sizeof m, m.rq.h.msgh_local_port, 0,
                              MACH_PORT_NULL);
  if (kr) return kr;
  return m.rp.h.msgh_id == id + 100 ? m.rp.kr : -1;
}

int main(void) {
  mach_port_t self = mach_task_self(), host = mach_host_self();

  // mach_port_allocate_name
  check("allocate_name: a receive right at the name asked",
        mach_port_allocate_name(self, MACH_PORT_RIGHT_RECEIVE, NAME_A) == KERN_SUCCESS);
  check("allocate_name: the name taken KERN_NAME_EXISTS",
        mach_port_allocate_name(self, MACH_PORT_RIGHT_RECEIVE, NAME_A) == KERN_NAME_EXISTS);
  check("allocate_name: the entry under another generation's name KERN_FAILURE",
        mach_port_allocate_name(self, MACH_PORT_RIGHT_RECEIVE, NAME_A ^ 4) == KERN_FAILURE);
  mach_port_t other = (NAME_C + 0x100) ^ 4;
  check("allocate_name: any generation may be asked for, and the name keeps it",
        mach_port_allocate_name(self, MACH_PORT_RIGHT_RECEIVE, other) == KERN_SUCCESS &&
            mach_port_mod_refs(self, other, MACH_PORT_RIGHT_RECEIVE, -1) == KERN_SUCCESS);
  check("allocate_name: MACH_PORT_NULL KERN_INVALID_VALUE",
        mach_port_allocate_name(self, MACH_PORT_RIGHT_RECEIVE, MACH_PORT_NULL) == KERN_INVALID_VALUE);
  check("allocate_name: an unknown right KERN_INVALID_VALUE", mach_port_allocate_name(self, 9, NAME_B) == KERN_INVALID_VALUE);
  check("allocate_name: the host port is no space KERN_INVALID_TASK",
        mach_port_allocate_name(host, MACH_PORT_RIGHT_RECEIVE, NAME_B) == KERN_INVALID_TASK);
  check("allocate_name: a port set", mach_port_allocate_name(self, MACH_PORT_RIGHT_PORT_SET, NAME_B) == KERN_SUCCESS);

  // set_mscount, set_seqno, get_srights, dnrequest_info
  mach_port_status_t st;
  check("set_mscount", mach_port_set_mscount(self, NAME_A, 5) == KERN_SUCCESS && status(NAME_A, &st) == 0 &&
                           st.mps_mscount == 5);
  check("set_seqno", mach_port_set_seqno(self, NAME_A, 42) == KERN_SUCCESS && status(NAME_A, &st) == 0 &&
                         st.mps_seqno == 42);
  check("set_mscount: MACH_PORT_NULL KERN_INVALID_RIGHT", mach_port_set_mscount(self, MACH_PORT_NULL, 1) == KERN_INVALID_RIGHT);
  check("set_seqno: a port set KERN_INVALID_RIGHT", mach_port_set_seqno(self, NAME_B, 1) == KERN_INVALID_RIGHT);
  check("set_mscount: a name of nothing KERN_INVALID_NAME", mach_port_set_mscount(self, NAME_C, 1) == KERN_INVALID_NAME);
  mach_port_rights_t srights = 9;
  check("get_srights: none yet", mach_port_get_srights(self, NAME_A, &srights) == KERN_SUCCESS && srights == 0);
  mach_port_insert_right(self, NAME_A, NAME_A, MACH_MSG_TYPE_MAKE_SEND);
  check("get_srights: one send right", mach_port_get_srights(self, NAME_A, &srights) == KERN_SUCCESS && srights == 1);
  check("get_srights: a name of nothing KERN_INVALID_NAME", mach_port_get_srights(self, NAME_C, &srights) == KERN_INVALID_NAME);
  unsigned int total = 7, used = 7;
  check("dnrequest_info", mach_port_dnrequest_info(self, NAME_A, &total, &used) == KERN_SUCCESS && used <= total);
  check("dnrequest_info: a port set KERN_INVALID_RIGHT", mach_port_dnrequest_info(self, NAME_B, &total, &used) == KERN_INVALID_RIGHT);

  // mach_port_allocate_qos
  mach_port_qos_t qos;
  mach_port_t name = MACH_PORT_NULL;
  memset(&qos, 0, sizeof qos);
  qos.name = 1;
  check("allocate_qos: a name given KERN_INVALID_ARGUMENT",
        mach_port_allocate_qos(self, MACH_PORT_RIGHT_RECEIVE, &qos, &name) == KERN_INVALID_ARGUMENT);
  memset(&qos, 0, sizeof qos);
  check("allocate_qos: a receive right", mach_port_allocate_qos(self, MACH_PORT_RIGHT_RECEIVE, &qos, &name) == KERN_SUCCESS &&
                                             name != MACH_PORT_NULL);
  qos.prealloc = 1;
  qos.len = 1024;
  check("allocate_qos: prealloc taken back",
        mach_port_allocate_qos(self, MACH_PORT_RIGHT_RECEIVE, &qos, &name) == KERN_SUCCESS && qos.prealloc == 0);
  qos.prealloc = 1;
  check("allocate_qos: prealloc of a port set KERN_INVALID_VALUE",
        mach_port_allocate_qos(self, MACH_PORT_RIGHT_PORT_SET, &qos, &name) == KERN_INVALID_VALUE);

  // mach_port_allocate_full
  memset(&qos, 0, sizeof qos);
  qos.name = 1;
  name = NAME_C;
  check("allocate_full: at the name asked",
        mach_port_allocate_full(self, MACH_PORT_RIGHT_RECEIVE, MACH_PORT_NULL, &qos, &name) == KERN_SUCCESS && name == NAME_C);
  check("allocate_full: the name taken KERN_NAME_EXISTS",
        mach_port_allocate_full(self, MACH_PORT_RIGHT_PORT_SET, MACH_PORT_NULL, &qos, &name) == KERN_NAME_EXISTS);
  check("allocate_full: a proto port KERN_INVALID_VALUE",
        mach_port_allocate_full(self, MACH_PORT_RIGHT_RECEIVE, self, &qos, &name) == KERN_INVALID_VALUE);
  memset(&qos, 0, sizeof qos);
  check("allocate_full: an unknown right KERN_INVALID_VALUE",
        mach_port_allocate_full(self, 9, MACH_PORT_NULL, &qos, &name) == KERN_INVALID_VALUE);
  name = MACH_PORT_NULL;
  check("allocate_full: a dead name",
        mach_port_allocate_full(self, MACH_PORT_RIGHT_DEAD_NAME, MACH_PORT_NULL, &qos, &name) == KERN_SUCCESS &&
            name != MACH_PORT_NULL);

  // guard_with_flags, swap_guard (NAME_A: a receive right with context 0)
  mach_port_context_t ctx = 0;
  check("guard_with_flags", mach_port_guard_with_flags(self, NAME_A, 0x1234, 0) == KERN_SUCCESS &&
                                mach_port_get_context(self, NAME_A, &ctx) == KERN_SUCCESS && ctx == 0x1234);
  check("guard_with_flags: guarded already KERN_INVALID_ARGUMENT",
        mach_port_guard_with_flags(self, NAME_A, 0x5678, 0) == KERN_INVALID_ARGUMENT);
  check("guard_with_flags: a port set KERN_INVALID_RIGHT", mach_port_guard_with_flags(self, NAME_B, 1, 0) == KERN_INVALID_RIGHT);
  check("guard_with_flags: MACH_PORT_NULL KERN_INVALID_NAME",
        mach_port_guard_with_flags(self, MACH_PORT_NULL, 1, 0) == KERN_INVALID_NAME);
  check("swap_guard: the wrong guard KERN_INVALID_ARGUMENT", mach_port_swap_guard(self, NAME_A, 0x9999, 0x42) == KERN_INVALID_ARGUMENT);
  check("swap_guard", mach_port_swap_guard(self, NAME_A, 0x1234, 0x42) == KERN_SUCCESS &&
                          mach_port_get_context(self, NAME_A, &ctx) == KERN_SUCCESS && ctx == 0x42);
  check("swap_guard: unguarded KERN_INVALID_ARGUMENT", mach_port_swap_guard(self, NAME_C, 0, 1) == KERN_INVALID_ARGUMENT);

  // get_set_status
  mach_port_name_t* members = 0;
  mach_msg_type_number_t nmembers = 9;
  check("get_set_status: an empty set", mach_port_get_set_status(self, NAME_B, &members, &nmembers) == KERN_SUCCESS &&
                                            nmembers == 0);
  mach_port_insert_member(self, NAME_A, NAME_B);
  check("get_set_status: its member", mach_port_get_set_status(self, NAME_B, &members, &nmembers) == KERN_SUCCESS &&
                                          nmembers == 1 && members && members[0] == NAME_A);
  if (members) vm_deallocate(self, (vm_address_t)members, nmembers * sizeof *members);
  check("get_set_status: a receive right KERN_INVALID_RIGHT",
        mach_port_get_set_status(self, NAME_A, &members, &nmembers) == KERN_INVALID_RIGHT);
  check("get_set_status: a name of nothing KERN_INVALID_NAME",
        mach_port_get_set_status(self, 0x7c03, &members, &nmembers) == KERN_INVALID_NAME);

  // kobject, kobject_description (ipc_info_object_type_t: 2 task control, ~0 no object)
  natural_t otype = 0;
  mach_vm_address_t oaddr = 1;
  check("kobject: the task port is a task control port",
        mach_port_kobject(self, self, &otype, &oaddr) == KERN_SUCCESS && otype == 2 && oaddr == 0);
  check("kobject: a plain port", mach_port_kobject(self, NAME_A, &otype, &oaddr) == KERN_SUCCESS && otype == ~0u);
  check("kobject: a port set KERN_INVALID_RIGHT", mach_port_kobject(self, NAME_B, &otype, &oaddr) == KERN_INVALID_RIGHT);
  check("kobject: a name of nothing KERN_INVALID_NAME", mach_port_kobject(self, 0x7c03, &otype, &oaddr) == KERN_INVALID_NAME);
  char desc[512];
  memset(desc, 'x', sizeof desc);
  check("kobject_description: the host port",
        mach_port_kobject_description(self, host, &otype, &oaddr, desc) == KERN_SUCCESS && otype == 3 && desc[0] == 0);

  // get_service_port_info: no port is a service port here
  mach_service_port_info_data_t spi;
  check("get_service_port_info: a plain port KERN_INVALID_CAPABILITY",
        mach_port_get_service_port_info(self, NAME_A, &spi) == KERN_INVALID_CAPABILITY);
  check("get_service_port_info: MACH_PORT_NULL KERN_INVALID_RIGHT",
        mach_port_get_service_port_info(self, MACH_PORT_NULL, &spi) == KERN_INVALID_RIGHT);
  check("get_service_port_info: a port set KERN_INVALID_RIGHT",
        mach_port_get_service_port_info(self, NAME_B, &spi) == KERN_INVALID_RIGHT);

  // special_reply_port_reset_link: DEVELOPMENT and DEBUG kernels only (not exported)
  uint32_t srp = NAME_A;
  check("special_reply_port_reset_link: KERN_NOT_SUPPORTED", raw_call(self, 3236, &srp, 4) == KERN_NOT_SUPPORTED);

  check("task_set_port_space", task_set_port_space(self, 4096) == KERN_SUCCESS);
  check("task_set_port_space: the host port KERN_INVALID_TASK", task_set_port_space(host, 4096) == KERN_INVALID_TASK);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
