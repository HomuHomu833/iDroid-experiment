// SPDX-License-Identifier: GPL-3.0-or-later
#include "../Native/Include/VphonedNative.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

static int opened, closed, last_closed, bind_error, listen_error, socket_error, chmod_error;
static struct sockaddr_un bound;
static int backlog_seen;
static mode_t chmod_mode;
static char chmod_path[256];

int fake_mkdir(const char *path, mode_t mode) { (void)path; (void)mode; return 0; }
int fake_unlink(const char *path) { (void)path; return 0; }
int fake_chmod(const char *path, mode_t mode) {
    if (chmod_error) { errno = chmod_error; return -1; }
    strlcpy(chmod_path, path, sizeof(chmod_path));
    chmod_mode = mode;
    return 0;
}
int fake_socket(int domain, int type, int protocol) {
    if (socket_error) { errno = socket_error; return -1; }
    return domain == AF_UNIX && type == SOCK_STREAM && protocol == 0 ? 100 + opened++ : -1;
}
int fake_bind(int descriptor, const struct sockaddr *address, socklen_t length) {
    (void)descriptor;
    if (bind_error) { errno = bind_error; return -1; }
    memcpy(&bound, address, length < sizeof(bound) ? length : sizeof(bound));
    return 0;
}
int fake_listen(int descriptor, int backlog) {
    (void)descriptor;
    backlog_seen = backlog;
    if (listen_error) { errno = listen_error; return -1; }
    return 0;
}
int fake_close(int descriptor) {
    closed++;
    last_closed = descriptor;
    errno = EIO; // close() may change errno
    return 0;
}

static int checks, failures;
static void check(bool condition, const char *message) {
    checks++;
    if (!condition) { failures++; printf("FAIL: %s\n", message); }
}
static void reset(void) {
    memset(&bound, 0, sizeof(bound));
    memset(chmod_path, 0, sizeof(chmod_path));
    opened = closed = last_closed = bind_error = listen_error = socket_error = chmod_error = 0;
    backlog_seen = 0;
    chmod_mode = 0;
}

int main(void) {
    reset();
    check(vp_vsock_listen(1339, 128) == 100 && opened == 1 && closed == 0,
          "opens AF_UNIX listener on /private/var/idroid/daemon.sock");
    check(bound.sun_family == AF_UNIX &&
              strcmp(bound.sun_path, "/private/var/idroid/daemon.sock") == 0 &&
              backlog_seen == 128 && chmod_mode == 0660,
          "binds expected path with backlog and 0660 mode");

    reset();
    bind_error = EADDRINUSE;
    check(vp_vsock_listen(1339, 128) == -1 && errno == EADDRINUSE && closed == 1 && last_closed == 100,
          "a failed bind is reported and closes the socket");

    reset();
    chmod_error = ENOENT;
    check(vp_vsock_listen(1339, 128) == 100 && opened == 1 && closed == 0,
          "ignores ENOENT from chmod when ikernel redirects socket outside guest root");

    reset();
    chmod_error = EPERM;
    check(vp_vsock_listen(1339, 128) == -1 && errno == EPERM && closed == 1 && last_closed == 100,
          "a failed chmod is reported and closes the socket");

    reset();
    listen_error = EPERM;
    check(vp_vsock_listen(1339, 128) == -1 && errno == EPERM && closed == 1 && last_closed == 100,
          "a failed listen is reported and closes the socket");

    reset();
    socket_error = EMFILE;
    check(vp_vsock_listen(1339, 128) == -1 && errno == EMFILE && closed == 0,
          "a failed socket call returns errno without closing");

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
