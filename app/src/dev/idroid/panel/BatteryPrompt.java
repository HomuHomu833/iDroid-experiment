// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Policy for warning the user when Android's battery optimization is still enabled for iDroid.
 * Keeping it pure lets unit tests cover setup skip confirmation, settings banner visibility,
 * and launch-time reminders (including re-warning if the OS later revokes the exemption).
 */
final class BatteryPrompt {
    static final class LaunchDecision {
        final boolean showPrompt;
        final boolean clearDismissed;

        LaunchDecision(boolean showPrompt, boolean clearDismissed) {
            this.showPrompt = showPrompt;
            this.clearDismissed = clearDismissed;
        }
    }

    private BatteryPrompt() { }

    /** Require explicit confirmation in SetupActivity before leaving the background step restricted. */
    static boolean confirmSetupSkip(boolean unrestricted) {
        return !unrestricted;
    }

    /** Show the warning banner on Settings home while battery optimization is still enabled. */
    static boolean showSettingsBanner(boolean unrestricted) {
        return !unrestricted;
    }

    /**
     * Decide whether MainActivity should show the launch-time warning dialog.
     * Observing an unrestricted state clears any prior dismissal so a later ROM/OS revocation
     * warns the user again. Automated script setups and companion watch windows stay silent.
     */
    static LaunchDecision onLaunch(boolean unrestricted, boolean dismissed,
            boolean setupByScript, boolean companion) {
        if (unrestricted) {
            return new LaunchDecision(false, dismissed);
        }
        if (setupByScript || companion || dismissed) {
            return new LaunchDecision(false, false);
        }
        return new LaunchDecision(true, false);
    }
}
