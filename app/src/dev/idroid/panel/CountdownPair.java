// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/** Follow one new native timer, only after observing both devices idle.
 * A new link has no authority over already running timers. */
final class CountdownPair {
    static final long EMPTY = 0, STOP = 1, PAUSED = 2, RUNNING = 3, BUSY = 4;

    static final class Reading {
        final long state, hi, lo;
        final double value, duration;

        Reading(long state, long hi, long lo, double value, double duration) {
            this.state = state;
            this.hi = hi;
            this.lo = lo;
            this.value = value;
            this.duration = duration;
        }

        boolean usable(double now) {
            double left = state == RUNNING ? value - now : value;
            return state == EMPTY || ((state == PAUSED || state == RUNNING)
                    && (hi != 0 || lo != 0) && duration >= 1 && duration <= 86400
                    && left >= 1 && left <= duration + 0.1);
        }

        boolean sameTimer(Reading other) {
            return hi == other.hi && lo == other.lo && duration == other.duration;
        }

        boolean matches(Reading other) {
            return state == other.state && duration == other.duration && Math.abs(value - other.value) < 0.25;
        }
    }

    private Reading phone, watch;

    // Caller supplies fresh snapshots and applies at most one change before
    // sampling again. An unexpected result disarms until both are idle.
    int target(Reading p, Reading w, double now) {
        Reading prevP = phone, prevW = watch;
        phone = watch = null;
        if (!p.usable(now) || !w.usable(now)) return -1;
        if (p.state == EMPTY && w.state == EMPTY) {
            phone = p;
            watch = w;
            return -1;
        }
        if (prevP == null) return -1;
        if (prevP.state == EMPTY) {
            if (p.state == RUNNING && w.state == EMPTY) return 1;
            if (w.state == RUNNING && p.state == EMPTY) return 0;
            return -1;
        }
        if (!prevP.usable(now) || !prevW.usable(now)
                || (p.state != EMPTY && !p.sameTimer(prevP))
                || (w.state != EMPTY && !w.sameTimer(prevW))) return -1;
        if (p.matches(w)) {
            phone = p;
            watch = w;
            return -1;
        }
        boolean pChanged = !p.matches(prevP), wChanged = !w.matches(prevW);
        if (pChanged == wChanged) return -1;
        // A changed deadline with the same state might be a restart. Do
        // not replace a timer or touch a timer whose identity changed.
        if (pChanged && p.state != prevP.state) return 1;
        if (wChanged && w.state != prevW.state) return 0;
        return -1;
    }

    boolean confirm(Reading source, Reading before, Reading reply, int target) {
        if (!source.matches(reply) || (before.state != EMPTY && reply.state != EMPTY
                && !before.sameTimer(reply))) return false;
        phone = target == 0 ? reply : source;
        watch = target == 1 ? reply : source;
        return true;
    }
}
