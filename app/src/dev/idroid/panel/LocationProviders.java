// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Chooses Android location providers for {@link LocationLink} according to fused-provider
 * availability and whether fine location permission is granted.
 */
final class LocationProviders {
    static final String FUSED = "fused";
    static final String GPS = "gps";
    static final String NETWORK = "network";

    private LocationProviders() {}

    static String[] direct(boolean hasFineLocation, int sdkInt) {
        if (hasFineLocation) return new String[] {GPS, NETWORK};
        if (sdkInt >= 31) return new String[] {NETWORK, GPS};
        return new String[] {NETWORK};
    }

    static String[] primary(boolean hasFusedProvider, boolean hasFineLocation, int sdkInt) {
        return hasFusedProvider ? new String[] {FUSED} : direct(hasFineLocation, sdkInt);
    }

    static String[] fallback(boolean hasFusedProvider, boolean hasFineLocation, int sdkInt) {
        return hasFusedProvider ? direct(hasFineLocation, sdkInt) : new String[0];
    }
}
