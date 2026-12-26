// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.util.Locale;

/** Verifies finger slot self-healing and synthetic edge-back swipe lifecycle in {@link TouchSlots}. */
public final class TouchSlotsTest extends TouchSlots {
    private long timerDelay;
    private String events = "";

    @Override
    void backTouch(int finger, int phase, float u, float v) {
        String p = phase == DOWN ? "bd" : phase == MOVE ? "bm" : phase == UP ? "bu" : "bc";
        events += String.format(Locale.ROOT, "%s%d:%.2f,%.2f ", p, finger, u, v);
    }

    @Override
    void cancelFinger(long nanos, int finger, float x, float y) {
        events += String.format(Locale.ROOT, "cf%d@%d:%.2f,%.2f ", finger, nanos, x, y);
    }

    @Override
    void scheduleBackStep(long delayMs) {
        timerDelay = delayMs > 0 ? delayMs : 0;
    }

    private void tick() {
        if (timerDelay <= 0) throw new AssertionError("expected active back-end timer");
        timerDelay = 0;
        run();
    }

    private void expect(String expected, boolean expectedTimer) {
        boolean hasTimer = timerDelay > 0;
        if (!events.equals(expected) || hasTimer != expectedTimer) {
            throw new AssertionError("expected '" + expected + "' timer=" + expectedTimer
                    + ", got '" + events + "' timer=" + hasTimer);
        }
        events = "";
    }

    private void testNormalCommitAndCancel() {
        // Left-edge predictive back swipe committed past halfway across 4 steps.
        if (!backStart(10L, 0.10f, 0.50f, false)) throw new AssertionError("backStart");
        if (!alone(0)) throw new AssertionError("single synthetic finger is alone");
        backMove(0.20f, 0.50f);
        expect("bd0:0.00,0.50 bm0:0.10,0.50 bm0:0.20,0.50 ", false);
        backEnd(true);
        expect("", true);
        tick();
        tick();
        tick();
        tick();
        expect("bm0:0.30,0.50 bm0:0.40,0.50 bm0:0.50,0.50 bm0:0.60,0.50 bu0:0.60,0.50 ", false);
        if (!isEmpty()) throw new AssertionError("slots must be empty after backEnd finishes");

        // Right-edge predictive back swipe cancelled returns to 1.00.
        backStart(20L, 0.80f, 0.40f, true);
        expect("bd0:1.00,0.40 bm0:0.80,0.40 ", false);
        backEnd(false);
        for (int i = 0; i < BACK_END_STEPS; ++i) tick();
        expect("bm0:0.85,0.40 bm0:0.90,0.40 bm0:0.95,0.40 bm0:1.00,0.40 bu0:1.00,0.40 ", false);
        if (!isEmpty()) throw new AssertionError("slots must be empty after cancelled backEnd");
    }

    private void testOverlappingAndStalledBackEnd() {
        // A second back swipe starting before the 48 ms tail completes flushes the first swipe
        // cleanly and starts the new swipe instead of dropping it behind backStep != 0.
        backStart(30L, 0.20f, 0.50f, false);
        events = "";
        backEnd(true);
        tick();  // step 1 of 4 -> 0.30
        events = "";

        // Second swipe arrives while timer is still pending (or even if View.postDelayed stalled).
        backStart(40L, 0.15f, 0.60f, false);
        expect("bm0:0.60,0.50 bu0:0.60,0.50 bd0:0.00,0.60 bm0:0.15,0.60 ", false);
        backMove(0.25f, 0.60f);
        expect("bm0:0.25,0.60 ", false);
        backEnd(true);
        for (int i = 0; i < BACK_END_STEPS; ++i) tick();
        if (!isEmpty()) throw new AssertionError("slots must be empty after overlapping backEnd");
        events = "";
    }

    private void testAbandonedOnBackStartedSelfHeals() {
        // Android starts onBackStarted without ever delivering onBackCancelled/onBackInvoked.
        backStart(50L, 0.12f, 0.50f, false);
        events = "";

        // Case 1: Focus loss (cancelAll) cancels the uncommitted synthetic back finger.
        cancelAll(100L, false);
        expect("bc0:0.12,0.50 ", false);
        if (!isEmpty()) throw new AssertionError("uncommitted back finger must be cleared on focus loss");

        // Case 2: No focus loss, user touches PanelView directly (ACTION_DOWN -> onPrimaryDown).
        backStart(150L, 0.18f, 0.45f, false);
        events = "";
        onPrimaryDown(200L);
        expect("bc0:0.18,0.45 ", false);
        int f = fingerOf(0, true);
        if (f != 0 || !alone(f)) throw new AssertionError("next touch must be alone in slot 0");
        release(f);

        // Case 3: Another onBackStarted arrives directly after an abandoned onBackStarted.
        backStart(250L, 0.08f, 0.30f, false);
        events = "";
        backStart(260L, 0.14f, 0.70f, false);
        expect("bc0:0.08,0.30 bd0:0.00,0.70 bm0:0.14,0.70 ", false);
        cancelAll(300L, true);
        events = "";
    }

    private void testOrphanedMultiTouchSlotSelfHeals() {
        // Two physical pointers go down (pointerId 0 in slot 0, pointerId 1 in slot 1).
        int f0 = fingerOf(0, true);
        int f1 = fingerOf(1, true);
        fingerX[f0] = 0.20f;
        fingerY[f0] = 0.80f;
        fingerX[f1] = 0.90f;
        fingerY[f1] = 0.50f;
        if (alone(f0) || alone(f1)) throw new AssertionError("two fingers down are not alone");

        // Sub-case A: Synthetic 1-pointer ACTION_CANCEL cancels BOTH physical slots, not just pointer 0.
        cancelPhysical(500L);
        expect("cf0@500:0.20,0.80 cf1@500:0.90,0.50 ", false);
        if (!isEmpty()) throw new AssertionError("cancelPhysical must clear all physical slots");

        // Sub-case B: Pointer 0 lifts normally, pointer 1's ACTION_UP is lost completely, then
        // a new single-finger gesture begins with ACTION_DOWN (onPrimaryDown).
        f0 = fingerOf(0, true);
        f1 = fingerOf(1, true);
        fingerX[f1] = 0.95f;
        fingerY[f1] = 0.40f;
        release(f0);  // pointer 0 lifted; pointer 1 leaked!
        if (isEmpty()) throw new AssertionError("slot 1 is leaked before ACTION_DOWN");

        onPrimaryDown(600L);
        expect("cf1@600:0.95,0.40 ", false);
        int next = fingerOf(0, true);
        if (next != 0 || !alone(next)) {
            throw new AssertionError("ACTION_DOWN must self-heal leaked slot 1 so new edge swipe is single-finger");
        }
        release(next);

        // Sub-case C: Pointer 1's ACTION_UP is lost and Android delivers onBackStarted directly
        // without a prior PanelView ACTION_DOWN. Cancellation must precede a solitary synthetic DOWN.
        f0 = fingerOf(0, true);
        f1 = fingerOf(1, true);
        fingerX[f1] = 0.85f;
        fingerY[f1] = 0.35f;
        release(f0);
        backStart(700L, 0.12f, 0.50f, false);
        expect("cf1@700:0.85,0.35 bd0:0.00,0.50 bm0:0.12,0.50 ", false);
        if (!alone(0)) throw new AssertionError("synthetic back finger must be alone after clearing physical orphan");
        backEnd(true);
        for (int i = 0; i < BACK_END_STEPS; ++i) tick();
        if (!isEmpty()) throw new AssertionError("slots must be empty after recovered backEnd");
        events = "";

        // Sub-case D: Separate app-switcher contact (>= 32) is preserved across physical cancellation.
        int swId = nextSwitcherId();
        int swSlot = fingerOf(swId, true);
        int physSlot = fingerOf(2, true);
        fingerX[physSlot] = 0.30f;
        fingerY[physSlot] = 0.70f;
        onPrimaryDown(800L);
        expect("cf1@800:0.30,0.70 ", false);
        if (!matches(swSlot, swId)) throw new AssertionError("switcher slot must survive cancelPhysical");
        release(swSlot);
    }

    private void testDetachFlushesEndingBack() {
        backStart(850L, 0.25f, 0.50f, false);
        events = "";
        backEnd(true);
        tick();  // step 1
        events = "";
        // View detaches mid-flick: cancelAll(..., true) flushes the lift instead of leaking SYNTHETIC.
        cancelAll(900L, true);
        expect("bm0:0.60,0.50 bu0:0.60,0.50 ", false);
        if (!isEmpty()) throw new AssertionError("detach must flush ending back and free slot");
    }

    private void testHomeSwipeCommitCancelAndHealing() {
        // Bottom-edge Home swipe starts at (0.50, 1.00) with at least HOME_START_LIFT, tracks
        // upward progress interactively, and flicks cleanly past HOME_COMMIT_Y over 3 steps.
        if (!homeStart(1000L, 0.0f)) throw new AssertionError("homeStart");
        if (!alone(0)) throw new AssertionError("synthetic home finger must be alone");
        homeMove(0.11f);
        expect("bd0:0.50,1.00 bm0:0.50,0.98 bm0:0.50,0.89 ", false);
        backEnd(true);
        if (timerDelay != HOME_END_STEP_MS) throw new AssertionError("expected HOME_END_STEP_MS, got " + timerDelay);
        expect("", true);
        tick();
        tick();
        tick();
        expect("bm0:0.50,0.81 bm0:0.50,0.73 bm0:0.50,0.65 bu0:0.50,0.65 ", false);
        if (!isEmpty()) throw new AssertionError("slots must be empty after home commit");

        // Deep drag (> 0.35 lift) still gets at least HOME_COMMIT_MIN_TRAVEL upward flick on commit.
        homeStart(1050L, 0.40f);
        homeMove(0.50f);
        expect("bd0:0.50,1.00 bm0:0.50,0.60 bm0:0.50,0.50 ", false);
        backEnd(true);
        for (int i = 0; i < HOME_END_STEPS; ++i) tick();
        expect("bm0:0.50,0.45 bm0:0.50,0.40 bm0:0.50,0.35 bu0:0.50,0.35 ", false);
        if (!isEmpty()) throw new AssertionError("slots must be empty after deep home commit");

        // Cancel from mid-drag animates back down to the bottom edge (1.00) and lifts.
        homeStart(1100L, 0.21f);
        expect("bd0:0.50,1.00 bm0:0.50,0.79 ", false);
        backEnd(false);
        for (int i = 0; i < HOME_END_STEPS; ++i) tick();
        expect("bm0:0.50,0.86 bm0:0.50,0.93 bm0:0.50,1.00 bu0:0.50,1.00 ", false);
        if (!isEmpty()) throw new AssertionError("slots must be empty after home cancel");

        // Cancel when already dragged back to the edge finishes immediately without waiting for timers.
        homeStart(1150L, 0.10f);
        homeMove(0.01f);
        events = "";
        backEnd(false);
        expect("bm0:0.50,1.00 bu0:0.50,1.00 ", false);
        if (!isEmpty()) throw new AssertionError("immediate cancel at rim must free slot");

        // A physical touch arriving mid-flick flushes the Home gesture to its target Y before touching down.
        homeStart(1200L, 0.20f);
        events = "";
        backEnd(true);
        tick();
        events = "";
        onPrimaryDown(1250L);
        expect("bm0:0.50,0.65 bu0:0.50,0.65 ", false);
        if (!isEmpty()) throw new AssertionError("onPrimaryDown must flush ending home flick");

        // homeLift maps inward horizontal pixel travel (including pillarboxed views) and falls back to progress.
        float portraitLift = homeLift(1170f - 255f, 1170, 2550f, 0f);
        if (Math.abs(portraitLift - 0.14f) > 0.001f) throw new AssertionError("portraitLift=" + portraitLift);
        float pillarboxLift = homeLift(2550f - 117f, 2550, 1170f, 0f);
        if (Math.abs(pillarboxLift - 0.14f) > 0.001f) throw new AssertionError("pillarboxLift=" + pillarboxLift);
        float clampedLift = homeLift(0f, 2550, 1170f, 1f);
        if (Math.abs(clampedLift - HOME_MAX_DRAG_LIFT) > 0.001f) throw new AssertionError("clampedLift=" + clampedLift);
        float fallbackLift = homeLift(Float.NaN, 1170, 2550f, 0.5f);
        if (Math.abs(fallbackLift - 0.5f * HOME_PROGRESS_LIFT) > 0.001f) throw new AssertionError("fallbackLift=" + fallbackLift);
    }

    public static void main(String[] args) {
        TouchSlotsTest t = new TouchSlotsTest();
        t.testNormalCommitAndCancel();
        t.testOverlappingAndStalledBackEnd();
        t.testAbandonedOnBackStartedSelfHeals();
        t.testOrphanedMultiTouchSlotSelfHeals();
        t.testDetachFlushesEndingBack();
        t.testHomeSwipeCommitCancelAndHealing();
        System.out.println("TouchSlotsTest: ok");
    }
}
