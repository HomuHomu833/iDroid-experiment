// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Effective pixel pitch in micrometres for the configured SensorWidth x SensorHeight geometry.
 * Camera2 reports SENSOR_INFO_PHYSICAL_SIZE for the full sensor array, while fwprep configures
 * FigCaptureStreamFormats with the chosen still/output size (often downscaled or aspect-cropped).
 */
final class CameraLensGeometry {
    private CameraLensGeometry() {}

    static double effectivePixelSizeUm(double physWidthMm, double physHeightMm,
                                       int sensorWidthPx, int sensorHeightPx) {
        if (!(physWidthMm > 0.0) || !(physHeightMm > 0.0)
                || !Double.isFinite(physWidthMm) || !Double.isFinite(physHeightMm)
                || sensorWidthPx <= 0 || sensorHeightPx <= 0) {
            return 0.0;
        }
        double longPhys = Math.max(physWidthMm, physHeightMm);
        double shortPhys = Math.min(physWidthMm, physHeightMm);
        double longPx = Math.max(sensorWidthPx, sensorHeightPx);
        double shortPx = Math.min(sensorWidthPx, sensorHeightPx);
        return 1000.0 * Math.min(longPhys / longPx, shortPhys / shortPx);
    }
}
