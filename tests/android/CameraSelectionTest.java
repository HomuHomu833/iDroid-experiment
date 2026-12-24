// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import dev.idroid.panel.CameraSelection.Request;

public final class CameraSelectionTest {
    private static CameraSelection<String> scan(Request request, String... ids) {
        CameraSelection<String> cameras = new CameraSelection<>(request);
        for (String id : ids) {
            boolean front = id.startsWith("front");
            boolean wide = id.contains("wide");
            if (!cameras.needs(front, wide) || id.endsWith("unusable")) continue;
            cameras.add(id, front, wide);
            if (cameras.complete()) break;
        }
        return cameras;
    }

    public static void main(String[] args) {
        String[] ids = {"back", "front", "wide-unusable", "back2", "wide", "wide2"};
        CameraSelection<String> inventory = scan(Request.INVENTORY, ids);
        if (!"back".equals(inventory.back) || !"front".equals(inventory.front) || !"wide".equals(inventory.wide))
            throw new AssertionError("a later logical camera must supply only the ultra wide lens");
        if (!inventory.back.equals(scan(Request.BACK, ids).selected())
                || !inventory.front.equals(scan(Request.FRONT, ids).selected())
                || !inventory.wide.equals(scan(Request.WIDE, ids).selected())
                || !inventory.wide.equals(scan(Request.PREFER_WIDE, ids).selected()))
            throw new AssertionError("live source disagrees with guest inventory");

        CameraSelection<String> logical = scan(Request.INVENTORY, "wide", "back", "front");
        if (!"wide".equals(logical.back) || !"wide".equals(logical.wide))
            throw new AssertionError("one logical camera may serve both rear lenses");
        String[] ordinary = {"front-wide", "back", "wide-unusable"};
        if (scan(Request.WIDE, ordinary).selected() != null)
            throw new AssertionError("no rear ultra wide");
        if (!"back".equals(scan(Request.PREFER_WIDE, ordinary).selected()))
            throw new AssertionError("stale preference must fall back to ordinary rear camera");

        // Zoom baseline translation: normal wide (1.0x) and ultra-wide (0.6x).
        assertClose(CameraSelection.effectiveZoomRatio(null, 1.0f, 0.6f, 20.0f), 1.0f, "wide 1x");
        assertClose(CameraSelection.effectiveZoomRatio(null, 3.0f, 0.6f, 20.0f), 3.0f, "wide 3x");
        assertClose(CameraSelection.effectiveZoomRatio(null, 25.0f, 0.6f, 20.0f), 20.0f, "wide clamp");
        assertClose(CameraSelection.effectiveZoomRatio(0.6f, 1.0f, 0.6f, 20.0f), 0.6f, "ultra-wide 1x stays 0.6x");
        assertClose(CameraSelection.effectiveZoomRatio(0.6f, 2.0f, 0.6f, 20.0f), 1.2f, "ultra-wide 2x");
        assertClose(CameraSelection.effectiveZoomRatio(0.6f, 5.0f, 0.6f, 20.0f), 3.0f, "ultra-wide 5x");
        if (CameraSelection.effectiveZoomRatio(0.6f, null, 0.6f, 20.0f) != 0.6f)
            throw new AssertionError("null guest zoom must preserve baseline");
        if (CameraSelection.effectiveZoomRatio(null, 3.0f, null, null) != null)
            throw new AssertionError("unsupported zoom range must leave ratio null");
        assertClose(CameraSelection.maxGuestZoom(null, 0.6f, 20.0f), 20.0f, "max guest zoom wide");
        assertClose(CameraSelection.maxGuestZoom(0.6f, 0.6f, 12.0f), 20.0f, "max guest zoom ultra-wide");
        assertClose(CameraSelection.maxGuestZoom(null, null, null), 1.0f, "unsupported max guest zoom");
    }

    private static void assertClose(Float actual, float expected, String label) {
        if (actual == null || Math.abs(actual - expected) > 1e-4f)
            throw new AssertionError(label + ": expected " + expected + ", got " + actual);
    }
}
