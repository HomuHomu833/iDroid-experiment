// SPDX-License-Identifier: GPL-3.0-or-later

package android.net;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Minimal Uri implementation matching Android's percent-encoding and decoded path segments. */
public class Uri {
    private final String raw;
    private final List<String> segments;

    private Uri(String raw, List<String> segments) {
        this.raw = raw;
        this.segments = Collections.unmodifiableList(segments);
    }

    public static Uri parse(String s) {
        int schemeEnd = s.indexOf("://");
        int pathStart = schemeEnd >= 0 ? s.indexOf('/', schemeEnd + 3) : s.indexOf('/');
        List<String> segs = new ArrayList<>();
        if (pathStart >= 0) {
            String path = s.substring(pathStart + 1);
            int q = path.indexOf('?');
            if (q >= 0) path = path.substring(0, q);
            int h = path.indexOf('#');
            if (h >= 0) path = path.substring(0, h);
            if (!path.isEmpty()) {
                for (String part : path.split("/", -1)) {
                    segs.add(decode(part));
                }
            }
        }
        return new Uri(s, segs);
    }

    public List<String> getPathSegments() {
        return segments;
    }

    public String getLastPathSegment() {
        return segments.isEmpty() ? null : segments.get(segments.size() - 1);
    }

    @Override
    public String toString() {
        return raw;
    }

    static String encodeSegment(String s) {
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            int c = b & 0xff;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '.' || c == '_' || c == '~') {
                sb.append((char) c);
            } else {
                sb.append('%');
                sb.append(Character.toUpperCase(Character.forDigit((c >> 4) & 0xf, 16)));
                sb.append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return sb.toString();
    }

    static String decode(String s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '%' && i + 2 < s.length()) {
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            byte[] b = String.valueOf(ch).getBytes(StandardCharsets.UTF_8);
            out.write(b, 0, b.length);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    public static final class Builder {
        private String scheme = "";
        private String authority = "";
        private final List<String> rawSegments = new ArrayList<>();
        private final List<String> decodedSegments = new ArrayList<>();

        public Builder scheme(String s) {
            scheme = s;
            return this;
        }

        public Builder authority(String a) {
            authority = a;
            return this;
        }

        public Builder appendPath(String seg) {
            rawSegments.add(encodeSegment(seg));
            decodedSegments.add(seg);
            return this;
        }

        public Uri build() {
            StringBuilder sb = new StringBuilder();
            sb.append(scheme).append("://").append(authority);
            for (String s : rawSegments) sb.append('/').append(s);
            return new Uri(sb.toString(), new ArrayList<>(decodedSegments));
        }
    }
}
