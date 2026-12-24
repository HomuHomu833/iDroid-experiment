// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

public final class CameraMeteringTest {
    private static void check(int rotation, int crop, int point, int left, int top) {
        boolean swap = rotation % 180 != 0;
        CameraMetering box = new CameraMetering(4096, 3072, swap ? 1080 : 1920, swap ? 1920 : 1080,
                swap ? 1080 : crop, swap ? crop : 1080, rotation, point);
        if (box.left != left || box.top != top || box.size != 384)
            throw new AssertionError(box.left + "," + box.top + " size " + box.size);
    }

    public static void main(String[] args) {
        // onConfigured reuses this same client state after pause/resume.
        CameraMetering.Point point = new CameraMetering.Point();
        point.update(196, 1440, 1080);
        if (!point.hasPoint()) throw new AssertionError("real center tap lost");
        point.update(2, 0, 0);
        if (point.hasPoint() || point.cropWidth != 0 || point.cropHeight != 0)
            throw new AssertionError("reopen would replay a cleared point");

        check(0, 1920, 128, 0, 384);
        check(0, 1920, 255, 3712, 2304);
        // A second crop to 4:3 excludes another 512 sensor columns on each side.
        check(0, 1440, 128, 512, 384);
        check(90, 1440, 128, 512, 2304);
        check(180, 1440, 128, 3200, 2304);
        check(270, 1440, 128, 3200, 384);
        if (!CameraMetering.hasMode(new int[]{4, 1}, 1) || CameraMetering.hasMode(new int[]{4}, 1)
                || CameraMetering.hasMode(null, 1)) throw new AssertionError();
    }
}
