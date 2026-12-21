// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/** Only the index into exit_categories survives. Never store the original log line. */
final class ExitSummary {
    /** Exit status of a child terminated by SIGKILL (128 + 9). */
    static final int SIGKILL_STATUS = 128 + 9;
    /** Android 12+'s default global cap on an app's child ("phantom") processes. */
    static final int PHANTOM_LIMIT = 32;
    /**
     * Lower bound on surviving child processes that distinguishes Phantom Process Killer
     * trimming down to 32 from a full cgroup/LMKD kill (0) or an early-boot kill, while
     * leaving margin for other apps sharing the global cap and daemons exiting after launchd.
     */
    static final int PHANTOM_SURVIVOR_FLOOR = 16;

    static int category(String line) {
        if (line == null) return 0;
        if (line.contains("guest breakpoint")) return 1;
        if (line.contains("panic")) return 2;
        if (line.contains("abort")) return 3;
        if (line.contains("exits, status")) return 4;
        return 0;
    }

    /**
     * Whether an unexpected launchd exit looks like Android's Phantom Process Killer:
     * Android 12+ (API 31+) with the phantom-process monitor still enabled (not known-OFF),
     * launchd died by SIGKILL (137) without its own crash/exit line in ikernel.log, and
     * surviving child processes sit right at or below the 32-process cap.
     */
    static boolean likelyPhantomKill(int sdkInt, boolean monitorEnabled, int exitCode, String why,
            int survivingChildren) {
        if (sdkInt < 31 || !monitorEnabled || exitCode != SIGKILL_STATUS) return false;
        if (why != null && !why.startsWith("last log: ")) return false;
        return survivingChildren >= PHANTOM_SURVIVOR_FLOOR && survivingChildren <= PHANTOM_LIMIT;
    }
}
