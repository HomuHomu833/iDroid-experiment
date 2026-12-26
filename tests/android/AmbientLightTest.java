// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Device test for AmbientLight state resets, stop gating, and non-finite lux filtering. */
public final class AmbientLightTest {
    private static final class RecordingSink implements AmbientLight.Sink {
        private final List<String> events = new ArrayList<>();
        private final AtomicReference<CountDownLatch> liveLatch = new AtomicReference<>();
        private final AtomicReference<Throwable> failure = new AtomicReference<>();

        @Override
        public synchronized void sensor(long nanos, int sensor, float x, float y, float z) {
            try {
                check(sensor == MotionSensors.AMBIENT_LIGHT, "unexpected sensor id: " + sensor);
                check(Float.isFinite(x) && Float.isFinite(y) && Float.isFinite(z),
                        "non-finite XYZ delivered: " + x + "," + y + "," + z);
                check(x >= 0f && y >= 0f && z >= 0f,
                        "negative XYZ delivered: " + x + "," + y + "," + z);
                events.add(sensor + "@" + nanos + ":" + x + "," + y + "," + z);
            } catch (Throwable t) {
                failure.compareAndSet(null, t);
            } finally {
                CountDownLatch latch = liveLatch.get();
                if (latch != null) latch.countDown();
            }
        }

        void rethrowIfFailed() throws Exception {
            Throwable t = failure.get();
            if (t instanceof Error) throw (Error) t;
            if (t instanceof Exception) throw (Exception) t;
        }

        synchronized void clear() {
            events.clear();
            failure.set(null);
        }

        void expectLive(CountDownLatch latch) {
            liveLatch.set(latch);
        }

        synchronized List<String> snapshot() {
            return new ArrayList<>(events);
        }
    }
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static SensorEvent makeEvent(Sensor sensor, long ts, float... vals) throws Exception {
        Constructor<SensorEvent> c = SensorEvent.class.getDeclaredConstructor(int.class);
        c.setAccessible(true);
        SensorEvent e = c.newInstance(vals.length);
        e.sensor = sensor;
        e.timestamp = ts;
        System.arraycopy(vals, 0, e.values, 0, vals.length);
        return e;
    }

    private static float[] daylightXyz(float lux) {
        float[] xy = AmbientLight.chromaticity(6504f);
        return new float[] {xy[0] / xy[1] * lux, lux, (1 - xy[0] - xy[1]) / xy[1] * lux};
    }

    private static boolean close(float a, float b) {
        return Float.isFinite(a) && Float.isFinite(b) && Math.abs(a - b) < 1e-3f;
    }

    @SuppressWarnings("deprecation")
    public static void main(String[] args) throws Exception {
        Looper.prepareMainLooper();
        Class<?> atCls = Class.forName("android.app.ActivityThread");
        Object at = atCls.getMethod("systemMain").invoke(null);
        Context ctx = (Context) atCls.getMethod("getSystemContext").invoke(at);
        SensorManager sm = (SensorManager) ctx.getSystemService(Context.SENSOR_SERVICE);
        HandlerThread ht = new HandlerThread("ambient-light-test");
        ht.start();
        CountDownLatch gate = new CountDownLatch(1);
        CountDownLatch blocked = new CountDownLatch(1);
        try {
            Handler h = new Handler(ht.getLooper());
            RecordingSink sink = new RecordingSink();
            AmbientLight al = new AmbientLight(sm, sink, h);
            Field luxF = AmbientLight.class.getDeclaredField("lux");
            luxF.setAccessible(true);
            Field cctF = AmbientLight.class.getDeclaredField("cct");
            cctF.setAccessible(true);
            Sensor lux = (Sensor) luxF.get(al);
            Sensor cct = (Sensor) cctF.get(al);
            check(lux != null, "expected a light sensor on device");

            // Hold the sensor handler thread so live HAL callbacks cannot race deterministic assertions.
            h.post(() -> {
                blocked.countDown();
                try {
                    gate.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            check(blocked.await(2, TimeUnit.SECONDS), "handler thread did not block");

            // While stopped, events must be dropped without mutating cached state.
            check(al.updateSample(false, 300f) == null, "sample while stopped must be ignored");
            check(al.updateSample(true, 3000f) == null, "cct while stopped must be ignored");

            // Enable and seed a valid lux + warm colour temperature.
            al.rate(50_000);
            check(al.updateSample(true, 3000f) == null, "cct before first lux must not emit");
            float[] lit = al.updateSample(false, 420f);
            check(lit != null && close(lit[1], 420f), "valid lux must emit 420");
            float[] day = daylightXyz(420f);
            check(lit[0] / lit[1] > day[0] / day[1] + 0.05f, "warm CCT should raise X/Y over daylight");

            // Out-of-range / NaN CCT values must leave lastKelvin intact.
            float[] keepWarm = al.updateSample(true, 999f);
            check(keepWarm != null && close(keepWarm[0], lit[0]), "CCT below 1000 K must be ignored");
            float[] keepWarm2 = al.updateSample(true, 25001f);
            check(keepWarm2 != null && close(keepWarm2[0], lit[0]), "CCT above 25000 K must be ignored");
            float[] keepWarm3 = al.updateSample(true, Float.NaN);
            check(keepWarm3 != null && close(keepWarm3[0], lit[0]), "NaN CCT must be ignored");

            // Non-finite lux values must be dropped without overwriting lastLux or emitting NaN/Inf.
            check(al.updateSample(false, Float.NaN) == null, "NaN lux must be dropped");
            check(al.updateSample(false, Float.POSITIVE_INFINITY) == null, "+Inf lux must be dropped");
            check(al.updateSample(false, Float.NEGATIVE_INFINITY) == null, "-Inf lux must be dropped");
            float[] afterBad = al.updateSample(true, 3000f);
            check(afterBad != null && close(afterBad[1], 420f), "non-finite lux must not corrupt lastLux");

            // Negative finite lux still clamps to 0.
            float[] neg = al.updateSample(false, -5f);
            check(neg != null && close(neg[1], 0f), "negative finite lux must clamp to 0");

            // off() must drop queued events and clear both lastLux and lastKelvin.
            al.updateSample(false, 250f);
            al.updateSample(true, 3000f);
            al.off();
            check(al.updateSample(false, 99f) == null, "post-off lux must be dropped");
            check(al.updateSample(true, 4000f) == null, "post-off cct must be dropped");
            al.rate(50_000);
            check(al.updateSample(true, 500f) == null, "cct after off+restart before lux must not emit stale lux");
            float[] fresh = al.updateSample(false, 100f);
            float[] expectedDay = daylightXyz(100f);
            check(fresh != null && close(fresh[0], expectedDay[0]) && close(fresh[1], expectedDay[1])
                    && close(fresh[2], expectedDay[2]), "lux after off+restart must use reset daylight Kelvin");

            // rate(0) must likewise drop queued events and clear cached lux and Kelvin.
            al.updateSample(true, 3000f);
            al.rate(0);
            check(al.updateSample(false, 77f) == null, "post-rate(0) lux must be dropped");
            al.rate(50_000);
            check(al.updateSample(true, Float.NaN) == null, "cct after rate(0)+restart before lux must not emit stale lux");
            float[] fresh2 = al.updateSample(false, 200f);
            float[] expectedDay2 = daylightXyz(200f);
            check(fresh2 != null && close(fresh2[0], expectedDay2[0]) && close(fresh2[1], expectedDay2[1])
                    && close(fresh2[2], expectedDay2[2]), "lux after rate(0)+restart must use reset daylight Kelvin");

            // Verify onSensorChanged with real SensorEvent objects (null/empty/NaN/Inf/post-off).
            sink.clear();
            al.onSensorChanged(null);
            al.onSensorChanged(makeEvent(lux, 1000L));
            al.onSensorChanged(makeEvent(lux, 2000L, Float.NaN));
            al.onSensorChanged(makeEvent(lux, 3000L, Float.POSITIVE_INFINITY));
            al.off();
            al.onSensorChanged(makeEvent(lux, 4000L, 123f));
            if (cct != null) al.onSensorChanged(makeEvent(cct, 5000L, 3000f));
            sink.rethrowIfFailed();
            check(sink.snapshot().isEmpty(), "bad and post-off events must emit nothing");

            // Verify live hardware delivery on this device.
            sink.clear();
            CountDownLatch liveLatch = new CountDownLatch(1);
            sink.expectLive(liveLatch);
            al.rate(50_000);
            gate.countDown();
            boolean gotLive = liveLatch.await(3, TimeUnit.SECONDS);
            al.off();
            sink.expectLive(null);
            sink.rethrowIfFailed();
            List<String> live = sink.snapshot();
            check(gotLive && !live.isEmpty(), "expected at least one live ambient light sample");
            System.out.println("AmbientLightTest: ok (lux=" + lux.getName()
                    + ", cct=" + (cct != null ? cct.getName() : "none")
                    + ", liveEvents=" + live.size()
                    + ", last=" + live.get(live.size() - 1) + ")");
        } finally {
            gate.countDown();
            ht.quitSafely();
        }
        System.exit(0);
    }
}
