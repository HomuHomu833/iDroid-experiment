// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.util.Arrays;

/** Unit tests for {@link LocationProviders}. */
public final class LocationProvidersTest {
    private static void checkArray(String[] actual, String[] expected, String msg) {
        if (!Arrays.equals(actual, expected)) {
            throw new AssertionError(msg + ": expected " + Arrays.toString(expected)
                    + ", got " + Arrays.toString(actual));
        }
    }

    public static void main(String[] args) {
        checkArray(LocationProviders.primary(true, true, 30), new String[] {"fused"}, "fused+fine api30 primary");
        checkArray(LocationProviders.fallback(true, true, 30), new String[] {"gps", "network"}, "fused+fine api30 fallback");
        checkArray(LocationProviders.primary(true, true, 31), new String[] {"fused"}, "fused+fine api31 primary");
        checkArray(LocationProviders.fallback(true, true, 31), new String[] {"gps", "network"}, "fused+fine api31 fallback");

        checkArray(LocationProviders.primary(true, false, 30), new String[] {"fused"}, "fused+coarse api30 primary");
        checkArray(LocationProviders.fallback(true, false, 30), new String[] {"network"}, "fused+coarse api30 fallback");
        checkArray(LocationProviders.primary(true, false, 31), new String[] {"fused"}, "fused+coarse api31 primary");
        checkArray(LocationProviders.fallback(true, false, 31), new String[] {"network", "gps"}, "fused+coarse api31 fallback");

        checkArray(LocationProviders.primary(false, true, 30), new String[] {"gps", "network"}, "direct+fine api30 primary");
        checkArray(LocationProviders.fallback(false, true, 30), new String[0], "direct+fine api30 fallback");
        checkArray(LocationProviders.primary(false, true, 31), new String[] {"gps", "network"}, "direct+fine api31 primary");
        checkArray(LocationProviders.fallback(false, true, 31), new String[0], "direct+fine api31 fallback");

        checkArray(LocationProviders.primary(false, false, 30), new String[] {"network"}, "direct+coarse api30 primary");
        checkArray(LocationProviders.fallback(false, false, 30), new String[0], "direct+coarse api30 fallback");
        checkArray(LocationProviders.primary(false, false, 31), new String[] {"network", "gps"}, "direct+coarse api31 primary");
        checkArray(LocationProviders.fallback(false, false, 31), new String[0], "direct+coarse api31 fallback");

        System.out.println("LocationProvidersTest: ok");
    }
}
