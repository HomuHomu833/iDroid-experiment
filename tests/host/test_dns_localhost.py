# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the daemon's UDP replies with a counting Android resolver substitute."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class LocalhostTest(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "requires XPC and CoreFoundation")
    def test_xpc_escaped_label(self):
        # Keep the production XPC handler. Substitute the Android resolver and
        # capture its asynchronous result without publishing a Mach service.
        code = r"""
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/sysctl.h>
#include <xpc/xpc.h>
static int calls;
static dispatch_semaphore_t ready;
static xpc_object_t results;
static int lookup(const char *key, void *out, size_t *len, void *name, size_t n) {
    assert(!strcmp(key, "net.idroid.resolve4"));
    ++calls;
    errno = EINVAL;
    return -1;
}
static void capture(xpc_connection_t peer, xpc_object_t event) {
    xpc_object_t records = xpc_dictionary_get_value(event, "results");
    if (!records) return;
    results = xpc_retain(records);
    dispatch_semaphore_signal(ready);
}
#define sysctlbyname lookup
#define xpc_connection_send_message capture
#define main service_main
#include "idroid-dns.c"
#undef main
static void check(const char *host, bool local) {
    calls = 0;
    xpc_object_t peer = xpc_dictionary_create(NULL, NULL, 0);
    xpc_object_t request = xpc_dictionary_create(NULL, NULL, 0);
    xpc_object_t params = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(request, "command", "getaddrinfo");
    xpc_dictionary_set_string(params, "hostname", host);
    xpc_dictionary_set_value(request, "params", params);
    answer((xpc_connection_t)peer, request);
    assert(!dispatch_semaphore_wait(ready, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)));
    assert(calls == !local && xpc_array_get_count(results) == 2);
    int seen = 0;
    for (size_t i = 0; i < 2; ++i) {
        xpc_object_t rr = xpc_array_get_value(results, i);
        int type = xpc_dictionary_get_uint64(rr, "rtype");
        assert(type == 1 || type == 28);
        seen |= type == 1 ? 1 : 2;
        size_t len;
        const void *data = xpc_dictionary_get_data(rr, "rdata", &len);
        assert(xpc_dictionary_get_int64(rr, "error") == (local ? 0 : -65554));
        if (!local) assert(!len);
        else if (type == 1) assert(len == 4 && !memcmp(data, "\177\0\0\1", 4));
        else assert(len == 16 && !memcmp(data, &in6addr_loopback, 16));
    }
    assert(seen == 3);
    xpc_release(results);
    xpc_release(params);
    xpc_release(request);
    xpc_release(peer);
}
int main(void) {
    ready = dispatch_semaphore_create(0);
    check("app.LOCALHOST.", true);
    check("app\\.localhost", false);
    check("notlocalhost", false);
    dispatch_release(ready);
}
"""
        with tempfile.TemporaryDirectory() as folder:
            exe = Path(folder) / "dns-xpc"
            dns = Path(__file__).resolve().parents[2] / "guest/dns"
            subprocess.run(["cc", "-fblocks", "-I", dns, "-framework", "CoreFoundation",
                            "-framework", "SystemConfiguration", "-x", "c", "-", "-o", exe],
                           input=code, text=True, check=True)
            subprocess.run([exe], check=True, timeout=10)

    def test_loopback_and_label_boundaries(self):
        src = (Path(__file__).resolve().parents[2] / "guest/dns/idroid-dns.c").read_text()
        helpers = src[src.index("enum { kTypeA ="):src.index("static void answer(")]
        udp = src[src.index("enum { kDnsHeader ="):src.index("static int serve_queries(void) {")]
        code = r"""
#include <arpa/inet.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
static int calls;
static int lookup(const char *key, void *out, size_t *len, void *name, size_t n) {
    assert(!strcmp(key, "net.idroid.resolve4") && *len >= 4);
    ++calls;
    uint32_t ip = htonl(0xc000020b);
    memcpy(out, &ip, 4);
    *len = 4;
    return 0;
}
static unsigned char response[512];
static size_t size;
#define sysctlbyname lookup
#define sendto(fd, buf, len, flags, addr, n) memcpy(response, buf, size = (len))
""" + helpers + udp + r"""
static void check(const char *labels, int type, const char *expected, int lookups) {
    struct Query q = {.len = 12};
    q.packet[5] = 1;
    memcpy(q.packet + q.len, labels, strlen(labels) + 1);
    q.len += strlen(labels) + 1;
    q.packet[q.len + 1] = type;
    q.packet[q.len + 3] = 1;
    q.len += 4;
    calls = size = 0;
    reply(&q);
    assert(calls == lookups && size >= q.len && !(response[3] & 15));
    assert(response[7] == (expected != NULL));
    if (!expected) { assert(size == q.len); return; }
    unsigned char ip[16];
    int len = type == 1 ? 4 : 16;
    assert(inet_pton(type == 1 ? AF_INET : AF_INET6, expected, ip) == 1);
    assert(size == q.len + 12 + len && response[q.len + 3] == type && response[q.len + 11] == len);
    assert(!memcmp(response + q.len + 12, ip, len));
}
int main(void) {
    assert(localhost_name("localhost", 9));
    const char escaped[] = "app\\.localhost";
    assert(!localhost_name(escaped, sizeof escaped - 1));
    check("\011LOCALHOST", 1, "127.0.0.1", 0);
    check("\003app\011localhost", 28, "::1", 0);
    check("\011localhost", 65, NULL, 0);
    check("\014notlocalhost", 1, "192.0.2.11", 1);
    check("\011localhost\007example", 28, NULL, 0);
}
"""
        with tempfile.TemporaryDirectory() as folder:
            exe = Path(folder) / "dns-localhost"
            subprocess.run(["cc", "-std=c11", "-x", "c", "-", "-o", exe],
                           input=code, text=True, check=True)
            subprocess.run([exe], check=True, timeout=5)


if __name__ == "__main__":
    unittest.main()
