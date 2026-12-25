// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

public final class UpdateVersionTest {
    private static void check(boolean ok, String msg) {
        if (!ok) throw new AssertionError(msg);
    }

    public static void main(String[] args) throws Exception {
        // Basic ordering and trailing zero equality.
        check(UpdateVersion.compare("0.10", "0.9") > 0, "0.10 > 0.9");
        check(UpdateVersion.compare("1.0", "1") == 0, "1.0 == 1");
        check(UpdateVersion.compare("0.12.0-89-g648bf35b", "0.12.0") == 0, "prerelease suffix ignored in compare");
        check(UpdateVersion.compare("000.012", "0.12") == 0, "leading zeros ignored");
        check(UpdateVersion.compare(null, "0") == 0, "null version treated as 0");
        check(UpdateVersion.compare("0.12.1", "0.12") > 0, "0.12.1 > 0.12");
        check(UpdateVersion.compare("0.12", "0.13") < 0, "0.12 < 0.13");

        // Arbitrary-length numeric components beyond Long.MAX_VALUE must not throw.
        String hugeA = "1.9999999999999999999999999999";
        String hugeB = "1.10000000000000000000000000000";
        check(UpdateVersion.compare(hugeA, hugeB) < 0, "huge decimal length compare");
        check(UpdateVersion.compare("000" + hugeA, hugeA) == 0, "huge decimal leading zero compare");
        check(UpdateVersion.compare("1.99999999999999999999", "1.99999999999999999998") > 0,
                "huge decimal same-length compare");

        // Build ordering.
        check(UpdateVersion.compareBuild("0.3-2-gabc1234", "0.3-1-gdef5678") > 0, "build commit count ordering");
        check(UpdateVersion.compareBuild("0.3-1-gdef5678", "0.3") > 0, "build after release");
        check(UpdateVersion.compareBuild("0.3-999999999999999999999", "0.3") == 0,
                "oversized commit count does not throw");
        check(UpdateVersion.compareBuild(null, "0.1") < 0, "null build ordering");

        // Bounded UTF-8 reading.
        byte[] ok = "hello-update".getBytes(StandardCharsets.UTF_8);
        check("hello-update".equals(UpdateVersion.readBounded(new ByteArrayInputStream(ok), ok.length)),
                "exact limit allowed");
        check(UpdateVersion.readBoundedBytes(new ByteArrayInputStream(ok), ok.length).length == ok.length,
                "exact byte limit allowed");
        boolean rejected = false;
        try {
            UpdateVersion.readBounded(new ByteArrayInputStream(ok), ok.length - 1);
        } catch (UpdateVersion.TooLargeException expected) {
            rejected = true;
        }
        check(rejected, "oversized input rejected with TooLargeException");
        boolean rejectedBytes = false;
        try {
            UpdateVersion.readBoundedBytes(new ByteArrayInputStream(ok), ok.length - 1);
        } catch (UpdateVersion.TooLargeException expected) {
            rejectedBytes = true;
        }
        check(rejectedBytes, "oversized byte input rejected with TooLargeException");
        check("".equals(UpdateVersion.readBounded(new ByteArrayInputStream(new byte[0]), 0)),
                "empty input at 0 limit allowed");

        // Single-line sanitization for cache headers.
        check("etag123".equals(UpdateVersion.singleLine("etag\r\n123\n")), "strip CR/LF");
        check("".equals(UpdateVersion.singleLine(null)), "null singleLine -> empty");

        // Cache filename validation.
        check("v0.12.0.txt".equals(UpdateVersion.cacheFileName("v0.12.0")), "normal tag");
        check("rel_v1.0.txt".equals(UpdateVersion.cacheFileName("rel/v1.0")), "slash tag flattened");
        check(UpdateVersion.cacheFileName(null) == null, "null tag rejected");
        check(UpdateVersion.cacheFileName("") == null, "empty tag rejected");
        check(UpdateVersion.cacheFileName(".") == null, "dot tag rejected");
        check(UpdateVersion.cacheFileName("..") == null, "dotdot tag rejected");
        check(UpdateVersion.cacheFileName("a/../b") == null, "traversal segment rejected");
        check(UpdateVersion.cacheFileName("a//b") == null, "empty segment rejected");
        check(UpdateVersion.cacheFileName("/v1") == null, "leading slash rejected");
        check(UpdateVersion.cacheFileName("v1\\x") == null, "backslash rejected");
        check(UpdateVersion.cacheFileName("v1\nx") == null, "LF rejected");
        check(UpdateVersion.cacheFileName("v1\0x") == null, "NUL rejected");

        System.out.println("UpdateVersionTest: PASS");
    }
}
