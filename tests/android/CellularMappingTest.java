// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.charset.StandardCharsets;

public final class CellularMappingTest {
    private static void type(int network, int override, int expected) {
        int got = CellularMapping.type(network, override);
        if (got != expected)
            throw new AssertionError("network " + network + ", override " + override + ": " + got + ", not " + expected);
    }

    private static void carrier(String name, String expected) {
        byte[] b = CellularMapping.carrier(name);
        if (b.length != CellularMapping.CARRIER_BYTES || b[b.length - 1] != 0)
            throw new AssertionError(name + ": no NUL-terminated field");
        String got = new String(b, StandardCharsets.UTF_8).replace("\0", "");
        if (!got.equals(expected)) throw new AssertionError(name + ": " + got);
    }

    private static String repeat(String s, int n) {
        StringBuilder b = new StringBuilder();
        while (n-- > 0) b.append(s);
        return b.toString();
    }

    public static void main(String[] args) {
        type(0, 0, 0);     // unknown
        type(2, 0, 3);     // EDGE
        type(15, 0, 4);    // HSPA+
        type(13, 0, 6);    // LTE
        type(13, 1, 9);    // LTE with carrier aggregation
        type(13, 3, 10);   // LTE with 5G beside it
        type(20, 0, 10);   // 5G alone
        type(20, 5, 11);
        type(18, 1, 0);    // calls over Wi-Fi are no mobile network

        carrier("", "");
        carrier("  Viettel ", "Viettel");
        carrier("中国移动", "中国移动");
        carrier(repeat("a", 80), repeat("a", 60));
        carrier(repeat("移", 30), repeat("移", 20));
        carrier("a" + repeat("移", 30), "a" + repeat("移", 19));
        System.out.println("CellularMappingTest: ok");
    }
}
