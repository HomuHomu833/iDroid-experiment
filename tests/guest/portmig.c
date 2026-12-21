// SPDX-License-Identifier: GPL-3.0-or-later

// Port space routines as XNU answers them (osfmk/ipc/mach_port.c, mach_debug.c):
// mach_port_allocate_name, _qos and _full, set_mscount, set_seqno, get_srights,
// dnrequest_info and task_set_port_space.
#include <mach/mach.h>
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

int main(void) {
  mach_port_t self = mach_task_self(), host = mach_host_self();

  // mach_port_allocate_name
  check("allocate_name: a receive right at the name asked",
        mach_port_allocate_name(self, MACH_PORT_RIGHT_RECEIVE, NAME_A) == KERN_SUCCESS);
  check("allocate_name: the name taken KERN_NAME_EXISTS",
        mach_port_allocate_name(self, MACH_PORT_RIGHT_RECEIVE, NAME_A) == KERN_NAME_EXISTS);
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

  check("task_set_port_space", task_set_port_space(self, 4096) == KERN_SUCCESS);
  check("task_set_port_space: the host port KERN_INVALID_TASK", task_set_port_space(host, 4096) == KERN_INVALID_TASK);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
