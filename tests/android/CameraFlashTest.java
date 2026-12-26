// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Host JVM unit tests for CameraFlash wire commands, AE/flash mode selection,
 * and AE precapture rules.
 */
public final class CameraFlashTest {
    private static int failures;

    private static void check(boolean cond, String msg) {
        if (!cond) {
            System.err.println("FAIL: " + msg);
            failures++;
        }
    }

    private static void testCommands() {
        check(!CameraFlash.isStillCommand(0), "0 is not a still command");
        check(CameraFlash.isStillCommand(CameraFlash.CMD_STILL_FLASH_OFF), "1 is flash off");
        check(!CameraFlash.isStillCommand(2), "2 is CameraMetering.CLEAR_POINT, not still");
        check(CameraFlash.isStillCommand(CameraFlash.CMD_STILL_FLASH_ON), "3 is flash on");
        check(CameraFlash.isStillCommand(CameraFlash.CMD_STILL_FLASH_AUTO), "4 is flash auto");
        check(!CameraFlash.isStillCommand(CameraFlash.CMD_ENABLE_SCENE_META), "5 is scene meta, not still");
        check(CameraFlash.CMD_TARGET_FPS == 6, "6 is target FPS, distinct from flash on");
        check(!CameraFlash.isStillCommand(CameraFlash.CMD_TARGET_FPS), "target FPS cannot trigger a still");
    }

    private static void testAeAndFlashModes() {
        // Rear camera with full AE modes, torch off.
        check(CameraFlash.resolveAeMode(CameraFlash.CMD_STILL_FLASH_OFF, false, true, true, true, true)
                == CameraFlash.AE_MODE_ON, "flash off -> AE_MODE_ON");
        check(CameraFlash.resolveAeMode(CameraFlash.CMD_STILL_FLASH_ON, false, true, true, true, true)
                == CameraFlash.AE_MODE_ON_ALWAYS_FLASH, "flash on -> AE_MODE_ON_ALWAYS_FLASH");
        check(CameraFlash.resolveAeMode(CameraFlash.CMD_STILL_FLASH_AUTO, false, true, true, true, true)
                == CameraFlash.AE_MODE_ON_AUTO_FLASH, "flash auto -> AE_MODE_ON_AUTO_FLASH");

        // When AE controls flash, FLASH_MODE stays OFF.
        check(CameraFlash.resolveFlashMode(CameraFlash.CMD_STILL_FLASH_ON, true, false, true, true)
                == CameraFlash.FLASH_MODE_OFF, "AE always-flash leaves FLASH_MODE_OFF");
        // Fallback when HAL lacks CONTROL_AE_MODE_ON_ALWAYS_FLASH: single flash on still only.
        check(CameraFlash.resolveFlashMode(CameraFlash.CMD_STILL_FLASH_ON, true, false, true, false)
                == CameraFlash.FLASH_MODE_SINGLE, "fallback still flash -> FLASH_MODE_SINGLE");
        check(CameraFlash.resolveFlashMode(CameraFlash.CMD_STILL_FLASH_ON, false, false, true, false)
                == CameraFlash.FLASH_MODE_OFF, "fallback preview stays FLASH_MODE_OFF");

        // Active torch keeps AE_MODE_ON + FLASH_MODE_TORCH even during still capture.
        check(CameraFlash.resolveAeMode(CameraFlash.CMD_STILL_FLASH_ON, true, true, true, true, true)
                == CameraFlash.AE_MODE_ON, "torch active overrides AE flash mode");
        check(CameraFlash.resolveFlashMode(CameraFlash.CMD_STILL_FLASH_OFF, false, true, true, true)
                == CameraFlash.FLASH_MODE_TORCH, "torch active -> FLASH_MODE_TORCH");

        // Front / flashless camera always stays AE_MODE_ON + FLASH_MODE_OFF.
        check(CameraFlash.resolveAeMode(CameraFlash.CMD_STILL_FLASH_ON, false, false, true, true, true)
                == CameraFlash.AE_MODE_ON, "flashless -> AE_MODE_ON");
        check(CameraFlash.resolveFlashMode(CameraFlash.CMD_STILL_FLASH_ON, true, true, false, false)
                == CameraFlash.FLASH_MODE_OFF, "flashless -> FLASH_MODE_OFF");
    }

    private static void testPrecaptureRules() {
        check(!CameraFlash.needsAePrecapture(CameraFlash.CMD_STILL_FLASH_OFF, false, true, true, true,
                CameraFlash.AE_STATE_FLASH_REQUIRED, true), "flash off never precaptures");
        check(CameraFlash.needsAePrecapture(CameraFlash.CMD_STILL_FLASH_ON, false, true, true, true,
                CameraFlash.AE_STATE_CONVERGED, false), "flash on always precaptures when AE always-flash exists");
        check(!CameraFlash.needsAePrecapture(CameraFlash.CMD_STILL_FLASH_ON, false, true, true, false,
                CameraFlash.AE_STATE_FLASH_REQUIRED, true), "flash on skips precapture without AE always-flash");
        check(!CameraFlash.needsAePrecapture(CameraFlash.CMD_STILL_FLASH_ON, true, true, true, true,
                CameraFlash.AE_STATE_FLASH_REQUIRED, true), "active torch skips precapture");
        check(!CameraFlash.needsAePrecapture(CameraFlash.CMD_STILL_FLASH_AUTO, false, true, true, true,
                CameraFlash.AE_STATE_CONVERGED, false), "auto flash skips precapture in bright converged scene");
        check(CameraFlash.needsAePrecapture(CameraFlash.CMD_STILL_FLASH_AUTO, false, true, true, true,
                CameraFlash.AE_STATE_CONVERGED, true), "auto flash precaptures in dark scene even when AE_MODE_ON converged");
        check(CameraFlash.needsAePrecapture(CameraFlash.CMD_STILL_FLASH_AUTO, false, true, true, true,
                CameraFlash.AE_STATE_FLASH_REQUIRED, false), "auto flash precaptures when flash required");
        check(CameraFlash.needsAePrecapture(CameraFlash.CMD_STILL_FLASH_AUTO, false, true, true, true,
                CameraFlash.AE_STATE_SEARCHING, false), "auto flash precaptures while AE is searching");

        check(!CameraFlash.isAePrecaptureDone(CameraFlash.AE_STATE_PRECAPTURE), "PRECAPTURE not done");
        check(!CameraFlash.isAePrecaptureDone(CameraFlash.AE_STATE_SEARCHING), "SEARCHING not done");
        check(CameraFlash.isAePrecaptureDone(CameraFlash.AE_STATE_CONVERGED), "CONVERGED is done");
        check(CameraFlash.isAePrecaptureDone(CameraFlash.AE_STATE_FLASH_REQUIRED), "FLASH_REQUIRED is done");
        check(CameraFlash.isAePrecaptureDone(CameraFlash.AE_STATE_LOCKED), "LOCKED is done");
        check(CameraFlash.isAePrecaptureDone(CameraFlash.AE_STATE_INACTIVE), "INACTIVE is done");
    }

    private static void testImageAvailableBeforeCaptureStarted() {
        for (boolean busy : new boolean[]{false, true}) {
            CameraFlash.PreviewShotTracker tracker = new CameraFlash.PreviewShotTracker();
            tracker.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
            int[] drains = {0};
            Runnable drain = () -> {
                drains[0]++;
                check(tracker.onFrameAcquired(100L, busy) == (busy
                        ? CameraFlash.PreviewShotTracker.ACTION_STORE_PREVIEW
                        : CameraFlash.PreviewShotTracker.ACTION_SEND_PREVIEW), "earlier preview stays a preview");
                check(tracker.onFrameAcquired(200L, busy) == (busy
                        ? CameraFlash.PreviewShotTracker.ACTION_STORE_STILL
                        : CameraFlash.PreviewShotTracker.ACTION_SEND_STILL), "matching flash frame becomes a still");
            };
            check(tracker.deferUntilFlashTimestamp(drain), "early image callback leaves queued frames intact");
            check(tracker.deferUntilFlashTimestamp(drain), "a second callback also waits");
            tracker.setFlashTimestamp(0);
            check(drains[0] == 0 && tracker.isBusyForNextFlash(), "invalid timestamp cannot release shutter");
            tracker.setFlashTimestamp(200L);
            tracker.setFlashTimestamp(200L);
            check(drains[0] == 1 && !tracker.awaitingFlash(), "timestamp wakes exactly one drain");
            check(!tracker.deferUntilFlashTimestamp(drain), "regular preview continues after match");
            if (busy) {
                check(tracker.onFrameAcquired(300L, true) == CameraFlash.PreviewShotTracker.ACTION_DROP,
                        "later preview cannot replace early flash under backpressure");
                tracker.clearPending(tracker.readerGeneration());
            }
            check(!tracker.isBusyForNextFlash(), "next shutter can proceed after delivery");
        }

        CameraFlash.PreviewShotTracker tracker = new CameraFlash.PreviewShotTracker();
        tracker.expectFlashShot(CameraFlash.CMD_STILL_FLASH_AUTO);
        Runnable stale = () -> { throw new AssertionError("drained obsolete reader"); };
        check(tracker.deferUntilFlashTimestamp(stale), "old reader deferred");
        check(tracker.onReaderClosed(true) == CameraFlash.CMD_STILL_FLASH_AUTO,
                "reopening before capture start recovers Auto");
        tracker.expectFlashShot(CameraFlash.CMD_STILL_FLASH_AUTO);
        tracker.setFlashTimestamp(400L);
        check(!tracker.deferUntilFlashTimestamp(stale), "timestamp before image needs no deferral");
        check(tracker.onFrameAcquired(500L, true) == CameraFlash.PreviewShotTracker.ACTION_STORE_PREVIEW,
                "a newer preview is not the still");
        check(tracker.isBusyForNextFlash(), "missed timestamp keeps the first shutter ahead of later ones");
        check(tracker.onReaderClosed(true) == CameraFlash.CMD_STILL_FLASH_AUTO,
                "missed timestamp survives reader restart");
        check(tracker.onReaderClosed(true) == 0, "recover a shutter at most once per reader");
        tracker.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
        tracker.deferUntilFlashTimestamp(stale);
        tracker.cancelFlashShot();
        tracker.setFlashTimestamp(600L);
        check(!tracker.isBusyForNextFlash(), "cancel releases a deferred reader");
    }

    private static void testPreviewShotTrackerUnderBackpressure() {
        CameraFlash.PreviewShotTracker tracker = new CameraFlash.PreviewShotTracker();
        int gen = tracker.readerGeneration();
        tracker.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
        check(tracker.awaitingFlash(), "expectFlashShot switches reader to ordered drain");
        tracker.setFlashTimestamp(2000L);

        // Pre-flash preview while sender is busy is stored as ordinary preview.
        check(tracker.onFrameAcquired(1000L, true) == CameraFlash.PreviewShotTracker.ACTION_STORE_PREVIEW,
                "earlier preview stored while busy");
        // Flashed frame arrives while sender is still busy -> replaces preview and reserves still.
        check(tracker.onFrameAcquired(2000L, true) == CameraFlash.PreviewShotTracker.ACTION_STORE_STILL,
                "exact timestamp match reserves flashed still");
        check(!tracker.awaitingFlash(), "matched flash clears target timestamp");
        // Next ordinary preview arriving before sender finishes must be dropped, not replace flashed still.
        check(tracker.onFrameAcquired(3000L, true) == CameraFlash.PreviewShotTracker.ACTION_DROP,
                "later preview cannot replace reserved flashed still");
        // Even if a plain shot is queued while flashed still is reserved, ordinary preview stays dropped.
        tracker.requestPlainShot();
        check(tracker.onFrameAcquired(4000L, true) == CameraFlash.PreviewShotTracker.ACTION_DROP,
                "queued plain shot cannot overwrite reserved flashed still");
        // Once reserved flashed still starts sending, the next frame satisfies the queued plain shot.
        tracker.clearPending(gen);
        check(tracker.onFrameAcquired(5000L, false) == CameraFlash.PreviewShotTracker.ACTION_SEND_STILL,
                "queued plain shot delivered on next frame");
        check(tracker.onFrameAcquired(6000L, false) == CameraFlash.PreviewShotTracker.ACTION_SEND_PREVIEW,
                "subsequent frame returns to ordinary preview");

        // Second flashed still must be serialized while the first reserved flash is undelivered,
        // and both stills must arrive in order once delivery clears.
        tracker.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
        tracker.setFlashTimestamp(7000L);
        check(tracker.onFrameAcquired(7000L, true) == CameraFlash.PreviewShotTracker.ACTION_STORE_STILL,
                "first flash reserved while busy");
        check(tracker.isBusyForNextFlash(), "second flash waits while first reserved still is undelivered");
        // Even if another frame arrives while reserved, it cannot overwrite the reserved still.
        check(tracker.onFrameAcquired(7500L, true) == CameraFlash.PreviewShotTracker.ACTION_DROP,
                "undelivered reserved still is never overwritten");
        tracker.clearPending(gen);
        check(!tracker.isBusyForNextFlash(), "delivery of first still unblocks second flash");
        tracker.expectFlashShot(CameraFlash.CMD_STILL_FLASH_AUTO);
        tracker.setFlashTimestamp(8000L);
        check(tracker.onFrameAcquired(8000L, false) == CameraFlash.PreviewShotTracker.ACTION_SEND_STILL,
                "second flash delivered after first");

        // Pending plain shutter must also serialize a subsequent flash shutter until delivered.
        CameraFlash.PreviewShotTracker mixed = new CameraFlash.PreviewShotTracker();
        int mixedGen = mixed.readerGeneration();
        mixed.requestPlainShot();
        check(mixed.isBusyForNextFlash(), "pending plain shutter blocks next flash until sent");
        check(mixed.onFrameAcquired(100L, true) == CameraFlash.PreviewShotTracker.ACTION_STORE_STILL,
                "plain shutter reserved while sender busy");
        check(mixed.isBusyForNextFlash(), "reserved plain shutter keeps flash serialized");
        mixed.clearPending(mixedGen);
        check(!mixed.isBusyForNextFlash(), "plain shutter delivery unblocks queued flash shutter");
        mixed.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
        mixed.setFlashTimestamp(200L);
        check(mixed.onFrameAcquired(200L, false) == CameraFlash.PreviewShotTracker.ACTION_SEND_STILL,
                "flash shutter delivered after plain shutter");

        // Plain still reserved while sending must be restored if the reader closes on pause/reopen.
        CameraFlash.PreviewShotTracker reopen = new CameraFlash.PreviewShotTracker();
        reopen.requestPlainShot();
        check(reopen.onFrameAcquired(100L, true) == CameraFlash.PreviewShotTracker.ACTION_STORE_STILL,
                "plain still reserved while sender busy");
        check(reopen.onReaderClosed(true) == 0, "plain still restores via plainShots, not flash mode");
        check(reopen.onFrameAcquired(200L, false) == CameraFlash.PreviewShotTracker.ACTION_SEND_STILL,
                "restored plain still delivered after reopen");
        check(reopen.onFrameAcquired(300L, false) == CameraFlash.PreviewShotTracker.ACTION_SEND_PREVIEW,
                "exactly one still delivered after reopen");

        // Flashed still reserved while sending must be returned for re-queue on pause/reopen,
        // and a stale sender callback from the old reader must not clear the replacement's reservation.
        CameraFlash.PreviewShotTracker flashReopen = new CameraFlash.PreviewShotTracker();
        int oldGen = flashReopen.readerGeneration();
        flashReopen.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
        flashReopen.setFlashTimestamp(500L);
        check(flashReopen.onFrameAcquired(500L, true) == CameraFlash.PreviewShotTracker.ACTION_STORE_STILL,
                "flashed still reserved while sender busy");
        check(flashReopen.onReaderClosed(true) == CameraFlash.CMD_STILL_FLASH_ON,
                "reserved flashed still mode returned on reopen for surviving client");
        int newGen = flashReopen.readerGeneration();
        check(newGen != oldGen, "reopen advances reader generation");
        flashReopen.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
        flashReopen.setFlashTimestamp(900L);
        check(flashReopen.onFrameAcquired(900L, true) == CameraFlash.PreviewShotTracker.ACTION_STORE_STILL,
                "replacement reader reserves new flashed still");
        // Stale completion from oldGen must NOT clear newGen's reservation.
        flashReopen.clearPending(oldGen);
        check(flashReopen.onFrameAcquired(950L, true) == CameraFlash.PreviewShotTracker.ACTION_DROP,
                "stale reader clearPending cannot allow preview to overwrite new reservation");
        flashReopen.clearPending(newGen);
        check(!flashReopen.isBusyForNextFlash(), "current reader clearPending releases reservation");
    }

    private static void testSceneMetaComputationAndEncoding() {
        // Bright room (f/1.6, 1/100s, ISO 100 -> EV100 ~= 8.0, Lux ~= 640): not dark, high SNR.
        CameraFlash.SceneMeta bright = CameraFlash.computeSceneMeta(
                10_000_000L, 100, 1.6f, CameraFlash.AE_STATE_CONVERGED, false);
        check(!bright.isDark(), "bright room is not dark");
        check((bright.flags & CameraFlash.SCENE_META_AE_STABLE) != 0, "converged AE is stable");
        check((bright.flags & CameraFlash.SCENE_META_AE_LIMITS_REACHED) == 0, "bright room not at AE limits");
        check(bright.lux >= 400, "bright room lux >= 400");
        check(bright.normalizedSnr > 22.0f, "bright room SNR exceeds all lens thresholds");
        check(bright.agc == 256, "ISO 100 -> AGC 256");

        // Dark room (f/1.6, 1/30s, ISO 3200 -> EV100 ~= 1.26, Lux ~= 6): dark, low SNR, AE limits.
        CameraFlash.SceneMeta dark = CameraFlash.computeSceneMeta(
                33_333_333L, 3200, 1.6f, CameraFlash.AE_STATE_CONVERGED, false);
        check(dark.isDark(), "dark room enters dark scene");
        check((dark.flags & CameraFlash.SCENE_META_AE_LIMITS_REACHED) != 0, "dark scene marks AE limits");
        check(dark.lux <= 25, "dark room lux <= 25");
        check(dark.normalizedSnr < 10.0f, "dark room SNR below all lens thresholds");
        check(dark.agc == 8192, "ISO 3200 -> AGC 8192");

        // Hysteresis zone (f/1.6, 1/30s, ISO 500 -> EV100 ~= 3.94): stays in previous state.
        CameraFlash.SceneMeta stayBright = CameraFlash.computeSceneMeta(
                33_333_333L, 500, 1.6f, CameraFlash.AE_STATE_CONVERGED, false);
        check(!stayBright.isDark(), "hysteresis keeps bright scene bright");
        CameraFlash.SceneMeta stayDark = CameraFlash.computeSceneMeta(
                33_333_333L, 500, 1.6f, CameraFlash.AE_STATE_CONVERGED, true);
        check(stayDark.isDark(), "hysteresis keeps dark scene dark");

        // FLASH_REQUIRED forces dark even without sensor exposure metadata.
        CameraFlash.SceneMeta flashReq = CameraFlash.computeSceneMeta(
                0L, 0, 0f, CameraFlash.AE_STATE_FLASH_REQUIRED, false);
        check(flashReq.isDark() && flashReq.normalizedSnr < 10.0f, "FLASH_REQUIRED forces dark scene");
        check(!flashReq.measured && !flashReq.isConfirmedBright(), "fallback without sensor stats is not measured");

        // Missing exposure/ISO under converged AE_MODE_ON must NOT count as confirmed bright.
        CameraFlash.SceneMeta missingStats = CameraFlash.computeSceneMeta(
                0L, 0, 0f, CameraFlash.AE_STATE_CONVERGED, false);
        check(!missingStats.measured && !missingStats.isConfirmedBright(),
                "missing sensor stats cannot confirm bright scene");
        check(CameraFlash.needsAePrecapture(CameraFlash.CMD_STILL_FLASH_AUTO, false, true, true, true,
                CameraFlash.AE_STATE_CONVERGED, !missingStats.isConfirmedBright()),
                "Auto still still runs precapture when exposure/ISO metadata is absent");

        // Wire encoding matches provider.m's packed SceneMeta layout (1 + 20 bytes).
        byte[] pkt = CameraFlash.encodeSceneMeta(dark);
        check(pkt.length == CameraFlash.SCENE_META_PACKET_BYTES, "packet length is 21 bytes");
        ByteBuffer bb = ByteBuffer.wrap(pkt).order(ByteOrder.LITTLE_ENDIAN);
        check(bb.get() == CameraFlash.FRAME_TAG_SCENE_META, "tag byte is 2");
        check(bb.getInt() == dark.flags, "encoded flags");
        check(bb.getInt() == dark.lux, "encoded lux");
        check(Math.abs(bb.getFloat() - dark.normalizedSnr) < 1e-6f, "encoded snr");
        check(Math.abs(bb.getFloat() - dark.exposureTimeSec) < 1e-6f, "encoded exposureTimeSec");
        check(bb.getInt() == dark.agc, "encoded agc");

        // Throttling: state change always sends; identical state waits 15 frames.
        check(CameraFlash.shouldSendSceneMeta(null, bright, 0), "first packet always sends");
        check(!CameraFlash.shouldSendSceneMeta(bright, bright, 5), "unchanged state throttled");
        check(CameraFlash.shouldSendSceneMeta(bright, bright, 15), "periodic refresh after 15 frames");
        check(CameraFlash.shouldSendSceneMeta(bright, dark, 1), "dark transition sends immediately");
    }

    public static void main(String[] args) {
        testCommands();
        testAeAndFlashModes();
        testPrecaptureRules();
        testImageAvailableBeforeCaptureStarted();
        testPreviewShotTrackerUnderBackpressure();
        testSceneMetaComputationAndEncoding();
        if (failures != 0) {
            System.err.println(failures + " CameraFlashTest failure(s)");
            System.exit(1);
        }
        System.out.println("CameraFlashTest: ok");
    }
}
