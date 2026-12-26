// SPDX-License-Identifier: GPL-3.0-or-later

package android.webkit;

import java.util.HashMap;
import java.util.Map;

public class MimeTypeMap {
    private static final MimeTypeMap INSTANCE = new MimeTypeMap();
    private static final Map<String, String> TYPES = new HashMap<>();

    static {
        TYPES.put("jpg", "image/jpeg");
        TYPES.put("jpeg", "image/jpeg");
        TYPES.put("png", "image/png");
        TYPES.put("heic", "image/heic");
        TYPES.put("mp4", "video/mp4");
        TYPES.put("mov", "video/quicktime");
        TYPES.put("pdf", "application/pdf");
        TYPES.put("txt", "text/plain");
        TYPES.put("html", "text/html");
    }

    public static MimeTypeMap getSingleton() {
        return INSTANCE;
    }

    public String getMimeTypeFromExtension(String ext) {
        return TYPES.get(ext);
    }
}
