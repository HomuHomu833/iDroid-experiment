// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

public class ExitSummaryTest {
    public static void main(String[] args) {
        String secret = "/private/user/Alice 192.0.2.4 0xaabbcc Serial=1234 https://private.invalid";
        String[] markers = {"", "guest breakpoint", "panic", "abort", "exits, status"};
        for (int i = 0; i < markers.length; i++)
            if (ExitSummary.category(secret + markers[i] + secret) != i) throw new AssertionError();
        if (ExitSummary.category(null) != 0) throw new AssertionError();

        // Android 12+ SIGKILL with monitor enabled, no direct launchd crash, and 16..32 survivors -> phantom kill.
        for (int api : new int[]{31, 34, 35}) {
            for (int survivors : new int[]{16, 24, 32}) {
                if (!ExitSummary.likelyPhantomKill(api, true, 137, null, survivors))
                    throw new AssertionError("expected phantom kill for api=" + api + " survivors=" + survivors);
            }
        }
        // Unrelated earlier daemon failure ("last log: ...") does not rule out a phantom kill of launchd.
        if (!ExitSummary.likelyPhantomKill(34, true, 137, "last log: pid 99 (foo) abort", 32))
            throw new AssertionError("expected phantom kill despite unrelated daemon log");

        // Devices whose phantom monitor is already disabled (Setup.Phantom.OFF) must be excluded.
        for (int survivors : new int[]{16, 24, 32}) {
            if (ExitSummary.likelyPhantomKill(34, false, 137, null, survivors))
                throw new AssertionError("monitor-off device must not be classified as phantom kill");
        }

        // Android 11 and earlier have no Phantom Process Killer.
        if (ExitSummary.likelyPhantomKill(30, true, 137, null, 32))
            throw new AssertionError("API 30 has no phantom limit");
        // Non-SIGKILL exits are never Phantom Process Killer.
        for (int code : new int[]{0, 'H', 'R', 1, 134, 139, 143}) {
            if (ExitSummary.likelyPhantomKill(34, true, code, null, 32))
                throw new AssertionError("unexpected phantom kill for exit status " + code);
        }
        // A direct launchd crash/exit line rules out silent external SIGKILL.
        if (ExitSummary.likelyPhantomKill(34, true, 137, "pid 1 (launchd) exits, status 1", 32))
            throw new AssertionError("direct launchd exit must not be classified as phantom kill");
        if (ExitSummary.likelyPhantomKill(34, true, 137, "launchd panic", 32))
            throw new AssertionError("direct launchd panic must not be classified as phantom kill");
        // 0..15 (full cgroup/LMKD or early kill) and >32 (single-process kill in a full boot) are excluded.
        for (int survivors : new int[]{-1, 0, 1, 15, 33, 120}) {
            if (ExitSummary.likelyPhantomKill(34, true, 137, null, survivors))
                throw new AssertionError("unexpected phantom kill for survivors=" + survivors);
        }

        System.out.println("ExitSummary OK");
    }
}
