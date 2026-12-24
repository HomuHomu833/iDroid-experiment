// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

public final class CameraLensGeometryTest {
    private static void approx(double got, double want, double tol, String what) {
        if (!(Math.abs(got - want) <= tol)) {
            throw new AssertionError(what + ": got " + got + ", want " + want);
        }
    }

    public static void main(String[] args) {
        // Mi 10 Pro rear: 9.6256 x 7.2192 mm (4:3) at 3264 x 2448 -> ~2.949 um.
        approx(CameraLensGeometry.effectivePixelSizeUm(9.6256, 7.2192, 3264, 2448),
                2.9490196, 1e-5, "Mi 10 Pro 3264x2448");
        // Same sensor on 8 GB phone using 1440 x 1080 -> ~6.684444 um (same FOV).
        approx(CameraLensGeometry.effectivePixelSizeUm(9.6256, 7.2192, 1440, 1080),
                6.6844444, 1e-5, "Mi 10 Pro 1440x1080");
        // 4:3 sensor center-cropped to 16:9 (1920 x 1080) preserves horizontal FOV.
        approx(CameraLensGeometry.effectivePixelSizeUm(9.6256, 7.2192, 1920, 1080),
                5.0133333, 1e-5, "4:3 cropped to 16:9");
        // 16:9 sensor center-cropped to 4:3 (1440 x 1080) preserves vertical FOV.
        approx(CameraLensGeometry.effectivePixelSizeUm(8.0, 4.5, 1440, 1080),
                4.1666667, 1e-5, "16:9 cropped to 4:3");
        // Swapped physical dimensions yield the same effective pixel pitch.
        approx(CameraLensGeometry.effectivePixelSizeUm(7.2192, 9.6256, 3264, 2448),
                2.9490196, 1e-5, "swapped physical orientation");
        // Invalid inputs return 0.
        approx(CameraLensGeometry.effectivePixelSizeUm(0.0, 7.2, 3264, 2448), 0.0, 0.0, "zero width");
        approx(CameraLensGeometry.effectivePixelSizeUm(9.6, -1.0, 3264, 2448), 0.0, 0.0, "negative height");
        approx(CameraLensGeometry.effectivePixelSizeUm(9.6, 7.2, 0, 2448), 0.0, 0.0, "zero px width");
        approx(CameraLensGeometry.effectivePixelSizeUm(Double.NaN, 7.2, 3264, 2448), 0.0, 0.0, "NaN width");
        approx(CameraLensGeometry.effectivePixelSizeUm(Double.POSITIVE_INFINITY, 7.2, 3264, 2448), 0.0, 0.0, "inf width");

        System.out.println("CameraLensGeometryTest: ok");
    }
}
