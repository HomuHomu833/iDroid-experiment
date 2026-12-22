// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Pattern;

/** Best-effort readings for device.txt, sampled only when exporting the logs. */
final class ThermalSnapshot {
    private ThermalSnapshot() {}

    // PowerManager.THERMAL_STATUS_* in order, available since API 29.
    private static final String[] LEVELS = {"none", "light", "moderate", "severe", "critical", "emergency", "shutdown"};

    static String describe(File sys, int status) {
        StringBuilder out = new StringBuilder("- Thermal status at export: ");
        out.append(status < 0 ? "unavailable" : status < LEVELS.length ? LEVELS[status] : Integer.toString(status));
        out.append("\n- CPU frequencies at export (scaling_cur_freq, kHz): ");
        samples(out, new File(sys, "devices/system/cpu/cpufreq"), "policy[0-9]+", "scaling_cur_freq", 16);
        out.append("\n- GPU frequency at export (Hz): ");
        String gpu = number(new File(sys, "class/kgsl/kgsl-3d0/gpuclk"));
        if (gpu != null) out.append("kgsl-3d0=").append(gpu);
        // Skip bandwidth governors such as gpu-bus and gpu-memlat.
        else samples(out, new File(sys, "class/devfreq"), "([a-z0-9._:-]+[.:])?(gpu|mali|kgsl-3d0)",
                "cur_freq", 16);
        out.append("\n- Thermal zones at export (raw temp): ");
        samples(out, new File(sys, "class/thermal"), "thermal_zone[0-9]+", "temp", 32);
        return out.toString();
    }

    private static void samples(StringBuilder out, File dir, String pattern, String attribute, int limit) {
        int start = out.length();
        try {
            Pattern match = Pattern.compile(pattern);
            String[] names = dir.list((parent, name) -> name.length() <= 64
                    && match.matcher(name.toLowerCase(Locale.ROOT)).matches());
            if (names != null) {
                Arrays.sort(names, (a, b) -> a.length() == b.length() ? a.compareTo(b)
                        : Integer.compare(a.length(), b.length()));
                for (int i = 0; i < Math.min(limit, names.length); i++) {
                    File node = new File(dir, names[i]);
                    String value = number(new File(node, attribute));
                    if (value == null) continue;
                    if (out.length() != start) out.append(", ");
                    out.append(names[i]);
                    if (attribute.equals("temp")) {
                        String type = read(new File(node, "type"));
                        if (type != null && type.matches("[a-zA-Z0-9_.: -]+")) out.append('(').append(type).append(')');
                    }
                    out.append('=').append(value);
                }
                if (names.length > limit) {
                    if (out.length() == start) out.append("unavailable");
                    out.append(" (truncated)");
                }
            }
        } catch (SecurityException ignored) {
            // Android often restricts access to individual sysfs classes.
        }
        if (out.length() == start) out.append("unavailable");
    }

    private static String number(File file) {
        String value = read(file);
        String pattern = file.getName().equals("temp") ? "-?[0-9]{1,10}" : "[0-9]{1,12}";
        return value != null && value.matches(pattern) ? value : null;
    }

    private static String read(File file) {
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] data = new byte[128];
            int n = 0;
            while (n < data.length) {
                int count = in.read(data, n, data.length - n);
                if (count <= 0) break;
                n += count;
            }
            return n <= 0 || n == data.length ? null : new String(data, 0, n, StandardCharsets.US_ASCII).trim();
        } catch (IOException | SecurityException ignored) {
            return null;
        }
    }
}
