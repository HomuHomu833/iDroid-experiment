// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/** Standalone unit test for {@link AudioIdlePolicy}. Run directly with {@code javac} and {@code java}. */
public final class AudioIdlePolicyTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) {
        AudioIdlePolicy p = new AudioIdlePolicy();

        // Initial hold starts at BASE_HOLD_MS and does not slide forward on repeated calls.
        check(p.currentHoldMs() == AudioIdlePolicy.BASE_HOLD_MS, "initial hold");
        long d0 = p.beginHold(1000);
        check(d0 == 1100, "first deadline: " + d0);
        check(p.isHolding(), "should be holding");
        check(p.shouldKeepHolding(1099), "keep holding before deadline");
        check(!p.shouldKeepHolding(1100), "stop at deadline");
        check(p.beginHold(1050) == d0, "deadline must not slide forward");
        check(p.nextWaitMs(1096, 10) == 4, "bounded wait near deadline");
        check(p.nextWaitMs(1050, 10) == 10, "bounded wait capped by chunk");
        check(p.nextWaitMs(1100, 10) == 1, "minimum wait at deadline");

        // Resuming during hold cancels hold and escalates hold duration up to MAX_HOLD_MS.
        p.onRealAudio(1060);
        check(!p.isHolding(), "hold cleared on real audio");
        check(p.currentHoldMs() == 200, "escalated to 200: " + p.currentHoldMs());
        p.beginHold(1200);
        p.onRealAudio(1220);
        check(p.currentHoldMs() == 400, "escalated to 400: " + p.currentHoldMs());
        p.beginHold(1500);
        p.onRealAudio(1520);
        check(p.currentHoldMs() == AudioIdlePolicy.MAX_HOLD_MS, "clamped at MAX_HOLD_MS");

        // Uninterrupted playback decays hold duration back to BASE_HOLD_MS one step per STABLE_PLAY_MS.
        p.onRealAudio(1520 + AudioIdlePolicy.STABLE_PLAY_MS);
        check(p.currentHoldMs() == 200, "decayed to 200: " + p.currentHoldMs());
        p.onRealAudio(1520 + 2 * AudioIdlePolicy.STABLE_PLAY_MS);
        check(p.currentHoldMs() == AudioIdlePolicy.BASE_HOLD_MS, "decayed to BASE_HOLD_MS");
        p.onRealAudio(1520 + 3 * AudioIdlePolicy.STABLE_PLAY_MS);
        check(p.currentHoldMs() == AudioIdlePolicy.BASE_HOLD_MS, "floor at BASE_HOLD_MS");

        // Resuming shortly after stop escalates; resuming after CHURN_WINDOW_MS resets.
        p.onStopped(20000);
        check(!p.isHolding(), "stop clears holding");
        p.onRealAudio(20150);
        check(p.currentHoldMs() == 200, "short post-stop gap escalates");
        p.onStopped(21000);
        p.onRealAudio(21000 + AudioIdlePolicy.CHURN_WINDOW_MS + 1);
        check(p.currentHoldMs() == AudioIdlePolicy.BASE_HOLD_MS, "long idle resets to base");

        // Partial carry (usable == 0) must not mask holding; reset clears everything.
        p.beginHold(30000);
        p.reset();
        check(!p.isHolding() && p.currentHoldMs() == AudioIdlePolicy.BASE_HOLD_MS, "reset");

        // Silence padding stays strictly within keepFrames and handles underrun / full queue.
        check(AudioIdlePolicy.silencePadFrames(960, 960) == 0, "full queue pads 0");
        check(AudioIdlePolicy.silencePadFrames(1200, 960) == 0, "overfull queue pads 0");
        check(AudioIdlePolicy.silencePadFrames(720, 960) == 240, "small deficit pads exact");
        // Small deficit stays exact and never overshoots keepFrames.
        check(AudioIdlePolicy.silencePadFrames(300, 960) == 660, "deficit brings queue to keepFrames");
        check(AudioIdlePolicy.silencePadFrames(0, 960) == 960, "empty queue refills keepFrames");
        check(AudioIdlePolicy.silencePadFrames(-100, 960) == 960, "negative ahead clamped safely");

        // Real tail detection ignores silence written after realEndFrame.
        check(AudioIdlePolicy.isRealAudioRemaining(1000, 999), "real frame remaining");
        check(!AudioIdlePolicy.isRealAudioRemaining(1000, 1000), "real tail drained");
        check(!AudioIdlePolicy.isRealAudioRemaining(1000, 1500), "playing silence only");

        // Bursty inter-chunk gaps escalate hold duration to absorb churn, then stop on real idle.
        long[] burstGapsMs = { 20, 40, 150, 260, 350, 1500 };
        AudioIdlePolicy sim = new AudioIdlePolicy();
        long now = 0;
        int prevented = 0;
        int stopped = 0;
        for (long g : burstGapsMs) {
            long deadline = sim.beginHold(now);
            if (now + g < deadline) {
                prevented++;
                sim.onRealAudio(now + g);
            } else {
                stopped++;
                sim.onStopped(deadline);
                sim.onRealAudio(now + g);
            }
            now += g + 300;
        }
        check(prevented == 5 && stopped == 1,
                "expected 5 prevented / 1 stopped, got " + prevented + "/" + stopped);

        // Each gap keeps 10 ms more ready, up to 60 ms or three quarters of the track, never less.
        int max = AudioIdlePolicy.maxCushion(1200, 3840, 48000);
        check(max == 2880, "60 ms at most: " + max);
        int cushion = 1200;
        int[] grown = { 1680, 2160, 2640, 2880, 2880 };
        for (int want : grown) {
            cushion = AudioIdlePolicy.cushionAfterGap(cushion, max, 48000);
            check(cushion == want, "cushion after a gap: " + cushion + ", not " + want);
        }
        check(AudioIdlePolicy.maxCushion(1200, 2400, 48000) == 1800, "a small track limits it");
        check(AudioIdlePolicy.maxCushion(1200, 1200, 48000) == 1200, "never below the first target");

        System.out.println("AudioIdlePolicyTest: ok");
    }
}
