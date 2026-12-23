// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * The optional Lock Screen: iOS locks itself when the user leaves iDroid or Android's
 * screen turns off, and wakes to its own Cover Sheet when they return, so dismissing it
 * plays iOS's own unlock animation. fwprep clears SBDontLockEver at boot prep where
 * Settings asks for it (Kernel, GuestFiles); PanelView presses the guest side button on
 * leaving and returning, reconciled by LockGate below. There is no guest passcode, so
 * this is not protection; Android's lock is.
 *
 * This class is the timing alone, so it can be tested without Android. PanelView owns
 * the button and the panel's power reports.
 */
final class LockScreen {
    /**
     * Panel preferences: lock iOS itself when the user leaves, and wake it to its own
     * Lock Screen when they come back. Off by default.
     */
    static final String LOCK_PREF = "lock_screen";

    /** A side-button press the panel itself makes, long enough for iOS to take it as one. */
    static final long SIDE_BUTTON_MS = 150;
    /**
     * How long a press may take to show in the panel's power state before the same
     * direction may press again. iOS sleeps and wakes in well under this; a press that
     * has not landed by then was not taken, not merely slow.
     */
    static final long SIDE_BUTTON_RETRY_MS = 3000;
    /**
     * How long a wanted state may wait for the panel to report (a reconnect, a slow
     * sleep) before it is stale: a want from minutes ago must not press the button
     * over whatever the user has done since.
     */
    static final long LOCK_WANT_TIMEOUT_MS = 30_000;

    /**
     * The Lock Screen setting's state: which side of the lock iOS should be on, against
     * what the panel last reported. The side button only toggles, and the report lags
     * the press (and a recreated panel has no report at all), so a leaving or returning
     * records the wanted end state and presses are reconciled against reports as they
     * land, rather than decided once from a possibly stale panel state. A quick
     * leave-and-return, a duplicate broadcast, and a slow guest sleep all settle on the
     * last wanted state with at most one press per direction change. Pure, so the races
     * are unit-tested; PanelView owns the button and the reports. Main thread.
     */
    static final class LockGate {
        private Boolean wanted;  // TRUE: locked (dark), FALSE: awake (lit), null: no want
        private Boolean inFlight;  // direction of a press not yet confirmed by a report
        private long pressedAt;
        private long wantedAt;

        /** The user is leaving (lock) or back (wake). True: press the side button now. */
        boolean want(boolean lock, boolean panelKnown, boolean panelOn, long now) {
            wanted = lock;
            wantedAt = now;
            // The state read here may predate a press still landing, so it is not a
            // fresh report: it must not settle the want (see reconcile).
            return reconcile(panelKnown, panelOn, now, false);
        }

        /**
         * A panel power report landed. True: press the side button now, because the
         * guest is on the wrong side of the wanted state and no press toward it is
         * still settling. A report matching the want does not settle it while a press
         * the other way is still in flight: that press is about to move the panel,
         * and the report after it is the one that decides.
         */
        boolean reconcile(boolean panelKnown, boolean panelOn, long now) {
            return reconcile(panelKnown, panelOn, now, true);
        }

        /**
         * As reconcile, with freshReport false for the retry timer (and want): the
         * panel state it reads is the last report, which may predate a press the
         * other way that is still landing, however long iOS takes over it. Such a
         * look must not settle a want that state happens to match; only a report
         * landing after the press, or the want timeout, resolves it. A same-direction
         * press that brought no report may still press again.
         */
        boolean reconcile(boolean panelKnown, boolean panelOn, long now, boolean freshReport) {
            if (wanted == null) return false;
            if (now - wantedAt > LOCK_WANT_TIMEOUT_MS) {
                cancel();
                return false;
            }
            if (!panelKnown) return false;
            boolean settling = inFlight != null && now - pressedAt < SIDE_BUTTON_RETRY_MS;
            if (panelOn != wanted) {  // locked is dark, awake is lit: already there
                if (inFlight != null && inFlight != wanted && (settling || !freshReport))
                    return false;  // a press the other way may yet move it: wait for its report
                wanted = null;
                inFlight = null;
                return false;
            }
            if (settling && inFlight == wanted) return false;
            inFlight = wanted;
            pressedAt = now;
            return true;
        }

        /** A want is still waiting for its report (or its press to land). */
        boolean pending() {
            return wanted != null;
        }

        /** The wanted state is awake: an automatic wake is already on its way. */
        boolean wantsAwake() {
            return wanted != null && !wanted;
        }

        /** The wanted state is locked: an automatic lock is already on its way. */
        boolean wantsLocked() {
            return wanted != null && wanted;
        }

        /** No want after all: the setting went off, or the guest is booting or failed. */
        void cancel() {
            wanted = null;
            inFlight = null;
        }
    }

    /**
     * Whether a panel link kept up only for a settling lock may retire: not while a
     * want is pending inside its reconciliation window, or a report landing after
     * the old fixed deadline (a wake slower than the retry wait) would reach a dead
     * link and strand iOS awake behind the user. The want timeout bounds the wait.
     */
    static boolean lockLinkMayRetire(boolean pending, long retiringForMs) {
        return !pending || retiringForMs > LOCK_WANT_TIMEOUT_MS + SIDE_BUTTON_RETRY_MS;
    }

    private LockScreen() {}
}
