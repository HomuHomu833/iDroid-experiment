// SPDX-License-Identifier: GPL-3.0-or-later
// Unix domain socket listener for idroid-daemon (/private/var/idroid/daemon.sock),
// replacing vphone-cli's VirtIO AF_VSOCK listener so Android connects directly to the
// shared guest root filesystem with the same HTTP/WebSocket API.
#include "Include/VphonedNative.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static const char kIDroidDaemonDir[] = "/private/var/idroid";
static const char kIDroidDaemonSocket[] = "/private/var/idroid/daemon.sock";

int vp_vsock_listen(uint32_t port, int backlog) {
    (void)port;
    (void)mkdir(kIDroidDaemonDir, 0755);
    (void)unlink(kIDroidDaemonSocket);

    int descriptor = socket(AF_UNIX, SOCK_STREAM, 0);
    if (descriptor < 0) return -1;

    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (strlen(kIDroidDaemonSocket) >= sizeof(address.sun_path)) {
        close(descriptor);
        errno = ENAMETOOLONG;
        return -1;
    }
    strlcpy(address.sun_path, kIDroidDaemonSocket, sizeof(address.sun_path));
    address.sun_len = (unsigned char)sizeof(address);

    if (bind(descriptor, (const struct sockaddr *)&address, sizeof(address)) != 0 ||
        (chmod(kIDroidDaemonSocket, 0660) != 0 && errno != ENOENT) ||
        listen(descriptor, backlog) != 0) {
        int error = errno;
        close(descriptor);
        errno = error;
        return -1;
    }
    return descriptor;
}
