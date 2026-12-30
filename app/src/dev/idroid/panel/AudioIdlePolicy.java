// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Adaptive silence-hold policy for {@link AudioLink}.
 *
 * <p>Prevents rapid {@code AudioTrack.stop()/start()} churn (and OEM scheduler resets such as
 * {@code reScheduleCpu()}) across brief inter-burst gaps during multitasking, while still stopping
 * the track promptly on genuine silence to avoid idle AudioFlinger activity and battery draw.
 */
final class AudioIdlePolicy {
    /** Initial silence-hold window after the real audio tail drains before stopping the track. */
    static final int BASE_HOLD_MS = 100;
    /** Maximum silence-hold window reached during rapid burst/gap churn. */
    static final int MAX_HOLD_MS = 400;
    /** If audio resumes within this window after a stop, escalate the next hold duration. */
    static final int CHURN_WINDOW_MS = 2000;
    /** Continuous uninterrupted playback required to decay the hold duration one step down. */
    static final int STABLE_PLAY_MS = 5000;
    /** Target silence chunk written per hold step to keep AudioFlinger fed without underruns. */
    static final int HOLD_CHUNK_MS = 10;
    /** Upper bound on queued silence kept ahead of the playback head while holding. */
    static final int HOLD_KEEP_MS = 20;

    /** What each gap in the sound adds to the frames kept ahead of the playback head. */
    static final int GAP_STEP_MS = 10;
    /** The most kept ahead: a slow phone gets a later sound rather than a broken one. */
    static final int MAX_CUSHION_MS = 60;

    private long holdMs = BASE_HOLD_MS;
    private boolean holding;
    private long holdDeadlineMs;
    private boolean hasStopped;
    private long lastStopMs;
    private boolean activeTiming;
    private long activeSinceMs;

    /** The most frames to keep ahead in a track of bufferFrames: a write must not wait for room. */
    static int maxCushion(int target, int bufferFrames, int rate) {
        return Math.max(target, Math.min(rate * MAX_CUSHION_MS / 1000, bufferFrames * 3 / 4));
    }

    /** The frames to keep ahead once the sound has had a gap, which `target` did not cover. */
    static int cushionAfterGap(int target, int max, int rate) {
        return Math.min(max, target + rate * GAP_STEP_MS / 1000);
    }

    long currentHoldMs() {
        return holdMs;
    }

    boolean isHolding() {
        return holding;
    }

    /**
     * Starts (or returns the active) silence-hold deadline once the real audio tail has drained.
     * Repeated calls while already holding do not extend the deadline.
     */
    long beginHold(long nowMs) {
        if (!holding) {
            holding = true;
            holdDeadlineMs = nowMs + holdMs;
            activeTiming = false;
        }
        return holdDeadlineMs;
    }

    boolean shouldKeepHolding(long nowMs) {
        return holding && nowMs < holdDeadlineMs;
    }

    /** Returns a bounded socket read timeout in milliseconds while waiting inside a hold window. */
    int nextWaitMs(long nowMs, int maxWaitMs) {
        int cap = Math.max(1, maxWaitMs);
        if (!holding) return cap;
        long remaining = holdDeadlineMs - nowMs;
        if (remaining <= 0) return 1;
        return (int) Math.min(cap, remaining);
    }

    /** Updates adaptive state when real PCM samples arrive from the guest audio socket. */
    void onRealAudio(long nowMs) {
        if (holding) {
            holding = false;
            holdDeadlineMs = 0;
            holdMs = Math.min(MAX_HOLD_MS, holdMs * 2L);
            activeSinceMs = nowMs;
            activeTiming = true;
            return;
        }
        if (hasStopped) {
            long sinceStop = nowMs - lastStopMs;
            if (sinceStop >= 0 && sinceStop <= CHURN_WINDOW_MS) {
                holdMs = Math.min(MAX_HOLD_MS, holdMs * 2L);
            } else {
                holdMs = BASE_HOLD_MS;
            }
            hasStopped = false;
            activeSinceMs = nowMs;
            activeTiming = true;
            return;
        }
        if (!activeTiming) {
            activeSinceMs = nowMs;
            activeTiming = true;
            return;
        }
        long activeMs = nowMs - activeSinceMs;
        if (activeMs >= STABLE_PLAY_MS && holdMs > BASE_HOLD_MS) {
            holdMs = Math.max(BASE_HOLD_MS, holdMs / 2L);
            activeSinceMs = nowMs;
        }
    }

    /** Records that the AudioTrack was stopped after the hold window expired or on EOF. */
    void onStopped(long nowMs) {
        holding = false;
        holdDeadlineMs = 0;
        activeTiming = false;
        hasStopped = true;
        lastStopMs = nowMs;
    }

    /** Resets all policy state for a freshly opened AudioTrack connection. */
    void reset() {
        holdMs = BASE_HOLD_MS;
        holding = false;
        holdDeadlineMs = 0;
        hasStopped = false;
        lastStopMs = 0;
        activeTiming = false;
        activeSinceMs = 0;
    }

    /**
     * Computes how many zero-PCM frames to append during a silence hold so queued frames stay
     * topped up to {@code keepFrames} (bounded by the caller's cushion buffer).
     */
    static int silencePadFrames(long aheadFrames, int keepFrames) {
        if (keepFrames <= 0) return 0;
        long clampedAhead = Math.max(0L, aheadFrames);
        if (clampedAhead >= keepFrames) return 0;
        return (int) Math.min(keepFrames, keepFrames - clampedAhead);
    }

    /** Returns whether any real (non-silence) PCM frame is still ahead of the playback head. */
    static boolean isRealAudioRemaining(long realEndFrame, long playedFrames) {
        return realEndFrame > playedFrames;
    }
}
