// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Pure-Java version comparison, cache-key validation, and bounded reading helpers for
 * {@link UpdateCheck}. Kept free of Android imports for host JVM testing.
 */
final class UpdateVersion {
    static final int MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
    static final int MAX_CACHE_BYTES = 2 * 1024 * 1024;

    private UpdateVersion() { }

    /**
     * Versions compared by their numeric components without fixed-width integer overflow:
     * "0.10" after "0.9", "1.0" equal to "1", and components past Long.MAX_VALUE compare
     * accurately without throwing NumberFormatException. Text after "-" is ignored.
     */
    static int compare(String a, String b) {
        String[] x = release(a).split("[^0-9]+");
        String[] y = release(b).split("[^0-9]+");
        int n = Math.max(x.length, y.length);
        for (int i = 0; i < n; i++) {
            String p = i < x.length ? x[i] : "";
            String q = i < y.length ? y[i] : "";
            int c = compareDecimal(p, q);
            if (c != 0) return c;
        }
        return 0;
    }

    private static String release(String version) {
        if (version == null) return "";
        int dash = version.indexOf('-');
        return dash < 0 ? version : version.substring(0, dash);
    }

    private static int compareDecimal(String a, String b) {
        int i = 0;
        while (i < a.length() && a.charAt(i) == '0') i++;
        int j = 0;
        while (j < b.length() && b.charAt(j) == '0') j++;
        int la = a.length() - i;
        int lb = b.length() - j;
        if (la != lb) return la < lb ? -1 : 1;
        for (int k = 0; k < la; k++) {
            char ca = a.charAt(i + k);
            char cb = b.charAt(j + k);
            if (ca != cb) return ca < cb ? -1 : 1;
        }
        return 0;
    }

    /**
     * Builds ordered by release version, then by commit count after the first dash
     * ("0.3-2-gabc1234" after "0.3-1-gdef5678", which is after "0.3").
     */
    static int compareBuild(String a, String b) {
        int c = compare(a, b);
        return c != 0 ? c : Long.compare(commitsAfter(a), commitsAfter(b));
    }

    private static long commitsAfter(String version) {
        if (version == null) return 0;
        String[] parts = version.split("-");
        return parts.length > 1 && parts[1].matches("[0-9]{1,18}") ? Long.parseLong(parts[1]) : 0;
    }

    /** Thrown when a bounded stream exceeds the configured byte limit. */
    static final class TooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        TooLargeException(String message) {
            super(message);
        }
    }

    /** Reads at most maxBytes from in, failing with TooLargeException if larger. */
    static byte[] readBoundedBytes(InputStream in, int maxBytes) throws IOException {
        if (maxBytes < 0) throw new IllegalArgumentException("negative maxBytes");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        for (int n; (n = in.read(buf)) != -1; ) {
            if (n == 0) continue;
            if (n > maxBytes - total) throw new TooLargeException("update response too large");
            out.write(buf, 0, n);
            total += n;
        }
        return out.toByteArray();
    }

    /** Reads at most maxBytes UTF-8 bytes from in, failing with TooLargeException if larger. */
    static String readBounded(InputStream in, int maxBytes) throws IOException {
        return new String(readBoundedBytes(in, maxBytes), StandardCharsets.UTF_8);
    }

    /** Strips CR/LF so line-delimited cache headers cannot split into extra fields. */
    static String singleLine(String value) {
        if (value == null) return "";
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c != '\r' && c != '\n') out.append(c);
        }
        return out.toString();
    }

    /**
     * Returns a flat single-segment cache filename for tag, or null if tag is unsafe
     * (null, empty, contains backslashes/controls, or contains "."/".." path segments).
     */
    static String cacheFileName(String tag) {
        if (tag == null || tag.isEmpty()) return null;
        for (int i = 0; i < tag.length(); i++) {
            char c = tag.charAt(i);
            if (c <= 0x1f || c == 0x7f || c == '\\') return null;
        }
        for (String part : tag.split("/", -1)) {
            if (part.isEmpty() || part.equals(".") || part.equals("..")) return null;
        }
        return tag.replace('/', '_') + ".txt";
    }
}
