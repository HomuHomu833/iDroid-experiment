// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class FirmwareRangeTest {
    private static final long SIZE = 11000000000L;

    private static void retry(String header) throws IOException {
        try {
            FirmwareRange.sameArchive(header, SIZE, 50, 79);
            throw new AssertionError(header);
        } catch (IOException expected) { }
    }

    private static void badRange(long from, long to) throws IOException {
        try {
            FirmwareRange.requestHeader(from, to);
            throw new AssertionError("requestHeader accepted " + from + "-" + to);
        } catch (IllegalArgumentException expected) { }
        try {
            FirmwareRange.sameArchive("bytes 0-0/1", 1, from, to);
            throw new AssertionError("sameArchive accepted " + from + "-" + to);
        } catch (IllegalArgumentException expected) { }
    }

    private static void badTail(long size, int maxBytes) {
        try {
            FirmwareRange.tailStart(size, maxBytes);
            throw new AssertionError("tailStart accepted " + size + ", " + maxBytes);
        } catch (IllegalArgumentException expected) { }
    }

    private static void responseHeaders() throws IOException {
        String match = "bytes 50-79/11000000000";
        String other = "bytes 0-29/11000000000";
        Map<String, List<String>> fields = new HashMap<>();
        fields.put(null, Collections.singletonList("HTTP/1.1 206 Partial Content"));
        fields.put("ETag", Collections.singletonList("abc"));
        retry(FirmwareRange.singleContentRange(fields));
        fields.put("content-range", Collections.singletonList(match));
        if (!match.equals(FirmwareRange.singleContentRange(fields))) throw new AssertionError("single range");
        fields.put("content-range", Arrays.asList(other, match));
        retry(FirmwareRange.singleContentRange(fields));
        fields.put("content-range", Arrays.asList(match, match));
        retry(FirmwareRange.singleContentRange(fields));
        fields.put("content-range", Collections.singletonList(match));
        fields.put("Content-Range", Collections.singletonList(other));
        retry(FirmwareRange.singleContentRange(fields));
        fields.put("Content-Range", Collections.singletonList("bytes */5000000000"));
        if (!FirmwareRange.unsatisfiedSameArchive(FirmwareRange.singleContentRange(fields), SIZE))
            throw new AssertionError("ambiguous 416");
    }

    private static void ifRange() {
        Map<String, List<String>> fields = new HashMap<>();
        fields.put(null, Collections.singletonList("HTTP/1.1 206 Partial Content"));
        if (FirmwareRange.strongETag(fields) != null) throw new AssertionError("missing ETag");
        for (String tag : Arrays.asList("W/\"v1\"", "v1", "\"a\", \"b\"", "\"two words\"")) {
            fields.put("etag", Collections.singletonList(tag));
            if (FirmwareRange.strongETag(fields) != null) throw new AssertionError(tag);
        }
        for (String tag : Arrays.asList("\"\"", "\"v1\"", "\"a,b\"")) {
            fields.put("etag", Collections.singletonList(tag));
            if (!tag.equals(FirmwareRange.strongETag(fields))) throw new AssertionError(tag);
        }
        fields.put("ETag", Collections.singletonList("\"other\""));
        if (FirmwareRange.strongETag(fields) != null) throw new AssertionError("repeated ETag");
    }

    public static void main(String[] args) throws Exception {
        long tailFrom = FirmwareRange.tailStart(SIZE, 65536);
        if (tailFrom != 10999934464L
                || FirmwareRange.tailStart(1024, 65536) != 0L
                || FirmwareRange.tailStart(65536, 65536) != 0L)
            throw new AssertionError("tailStart");
        badTail(0, 65536);
        badTail(-1, 65536);
        badTail(SIZE, 0);
        badTail(SIZE, -1);

        if (!"bytes=10999934464-10999999999".equals(FirmwareRange.requestHeader(tailFrom, SIZE - 1))
                || !"bytes=0-0".equals(FirmwareRange.requestHeader(0, 0)))
            throw new AssertionError("requestHeader");
        badRange(-65536, -1);
        badRange(-1, 0);
        badRange(80, 79);

        if (!FirmwareRange.sameArchive("bytes 10999934464-10999999999/11000000000", SIZE, tailFrom, SIZE - 1)
                || !FirmwareRange.sameArchive("Bytes 50-79/*", SIZE, 50, 79)
                || !FirmwareRange.sameArchive("bytes 50-79/11000000000", SIZE, 50, 79)
                || FirmwareRange.sameArchive("bytes 50-79/80", SIZE, 50, 79)
                || FirmwareRange.sameArchive("bytes 50-79/12000000000", SIZE, 50, 79)
                || FirmwareRange.sameArchive("bytes 10999934464-10999950000/10999950001", SIZE, tailFrom, SIZE - 1))
            throw new AssertionError("archive length or range");
        responseHeaders();
        ifRange();
        retry(null);
        retry("bytes 0-29/*, bytes 50-79/*");
        retry("bytes 51-80/11000000000");
        retry("bytes 50-78/11000000000");
        // An invalid response cannot establish a change of archive, even with a different total.
        retry("bytes 50-79/79");
        retry("bytes 50-79/60");
        retry("bytes 79-50/120");
        retry("bytes 50-99999999999999999999/120");
        retry("bytes 50-79/unknown");
        retry("bytes 50-79/99999999999999999999");

        if (FirmwareRange.unsatisfiedSameArchive("bytes */5000000000", SIZE)
                || FirmwareRange.unsatisfiedSameArchive("Bytes  */0", SIZE)
                || !FirmwareRange.unsatisfiedSameArchive("bytes */11000000000", SIZE)
                || !FirmwareRange.unsatisfiedSameArchive(null, SIZE)
                || !FirmwareRange.unsatisfiedSameArchive("", SIZE)
                || !FirmwareRange.unsatisfiedSameArchive("bytes */99999999999999999999", SIZE)
                || !FirmwareRange.unsatisfiedSameArchive("bytes 0-10/5000000000", SIZE))
            throw new AssertionError("unsatisfiedSameArchive");

        byte[] header = new byte[30];
        header[29] = 7;
        if (!Arrays.equals(header, FirmwareRange.metadata(new ByteArrayInputStream(header), 30)))
            throw new AssertionError("complete local header");
        try {
            FirmwareRange.metadata(new ByteArrayInputStream(header, 0, 29), 30);
            throw new AssertionError("truncated local header");
        } catch (EOFException expected) { }

        metadataDeadline();
        remainingTimeout();
        zipBounds();
        System.out.println("FirmwareRangeTest passed");
    }

    private static ByteBuffer cdEntry(String name, long size, long compressedSize, long header,
                                      byte[] extra, int commentLen) {
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        ByteBuffer b = ByteBuffer.allocate(46 + nameBytes.length + extra.length + commentLen)
                .order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0, 0x02014b50);
        b.putShort(10, (short) 8);
        b.putInt(16, 0x12345678);
        b.putInt(20, (int) compressedSize);
        b.putInt(24, (int) size);
        b.putShort(28, (short) nameBytes.length);
        b.putShort(30, (short) extra.length);
        b.putShort(32, (short) commentLen);
        b.putInt(42, (int) header);
        b.position(46);
        b.put(nameBytes);
        b.put(extra);
        b.position(0);
        return b;
    }

    private static void badCd(ByteBuffer cd, long archiveSize, Set<String> wanted, String label) {
        try {
            FirmwareRange.parseCentralDirectory(cd, archiveSize, wanted);
            throw new AssertionError("accepted " + label);
        } catch (IOException expected) { }
    }

    private static void zipBounds() throws IOException {
        // EOCD signature embedded inside an archive comment must be skipped.
        ByteBuffer tail = ByteBuffer.allocate(22 + 25).order(ByteOrder.LITTLE_ENDIAN);
        tail.putInt(0, 0x06054b50);
        tail.putShort(20, (short) 25);
        tail.putInt(22, 0x06054b50);
        tail.putShort(42, (short) 0);
        if (FirmwareRange.findEocd(tail) != 0) throw new AssertionError("findEocd spoofed by comment");
        ByteBuffer badComment = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN);
        badComment.putInt(0, 0x06054b50);
        badComment.putShort(20, (short) 5);
        if (FirmwareRange.findEocd(badComment) != -1) throw new AssertionError("findEocd accepted short comment");

        Set<String> wanted = new HashSet<>(Collections.singletonList("a.dmg"));

        // Valid ZIP64 entry carrying size, compressedSize, and header offset.
        ByteBuffer z64 = ByteBuffer.allocate(4 + 24).order(ByteOrder.LITTLE_ENDIAN);
        z64.putShort(0, (short) 1);
        z64.putShort(2, (short) 24);
        z64.putLong(4, 5_000_000_000L);
        z64.putLong(12, 4_000_000_000L);
        z64.putLong(20, 100L);
        ByteBuffer good = cdEntry("a.dmg", 0xffffffffL, 0xffffffffL, 0xffffffffL, z64.array(), 0);
        List<FirmwareRange.ZipEntryInfo> parsed = FirmwareRange.parseCentralDirectory(good, 5_000_000_000L, wanted);
        if (parsed.size() != 1 || parsed.get(0).size != 5_000_000_000L
                || parsed.get(0).compressedSize != 4_000_000_000L || parsed.get(0).header != 100L)
            throw new AssertionError("valid ZIP64 entry");

        // Truncated central directory entry (name/comment extends past buffer).
        ByteBuffer truncEntry = ByteBuffer.allocate(46 + 2).order(ByteOrder.LITTLE_ENDIAN);
        truncEntry.putInt(0, 0x02014b50);
        truncEntry.putShort(28, (short) 10);
        badCd(truncEntry, SIZE, wanted, "truncated CD entry");

        // Extra sub-field extending past extraLen.
        ByteBuffer badExtra = ByteBuffer.allocate(6).order(ByteOrder.LITTLE_ENDIAN);
        badExtra.putShort(0, (short) 1);
        badExtra.putShort(2, (short) 8);
        badCd(cdEntry("a.dmg", 10, 10, 0, badExtra.array(), 0), SIZE, wanted, "overflowing extra field");

        // Trailing 2-byte extra fragment (< 4-byte header).
        badCd(cdEntry("a.dmg", 10, 10, 0, new byte[]{1, 0}, 0), SIZE, wanted, "short extra header");

        // ZIP64 extra field missing required 8-byte header value.
        ByteBuffer shortZ64 = ByteBuffer.allocate(4 + 16).order(ByteOrder.LITTLE_ENDIAN);
        shortZ64.putShort(0, (short) 1);
        shortZ64.putShort(2, (short) 16);
        shortZ64.putLong(4, 5_000_000_000L);
        shortZ64.putLong(12, 4_000_000_000L);
        badCd(cdEntry("a.dmg", 0xffffffffL, 0xffffffffL, 0xffffffffL, shortZ64.array(), 0),
                SIZE, wanted, "truncated ZIP64 extra field");

        // Negative 64-bit ZIP64 header offset.
        ByteBuffer negZ64 = ByteBuffer.allocate(4 + 8).order(ByteOrder.LITTLE_ENDIAN);
        negZ64.putShort(0, (short) 1);
        negZ64.putShort(2, (short) 8);
        negZ64.putLong(4, -1L);
        badCd(cdEntry("a.dmg", 10, 10, 0xffffffffL, negZ64.array(), 0), SIZE, wanted, "negative ZIP64 header");

        // Local header data offset bounds.
        ByteBuffer lh = ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN);
        lh.putInt(0, 0x04034b50);
        lh.putShort(26, (short) 5);
        lh.putShort(28, (short) 10);
        if (FirmwareRange.memberDataOffset(lh, 100L, 55L, 200L) != 145L)
            throw new AssertionError("valid memberDataOffset");
        try {
            FirmwareRange.memberDataOffset(lh, 100L, 56L, 200L);
            throw new AssertionError("accepted payload past archive end");
        } catch (IOException expected) { }
        try {
            FirmwareRange.memberDataOffset(lh, Long.MAX_VALUE - 10L, 1L, Long.MAX_VALUE);
            throw new AssertionError("accepted overflowing local header offset");
        } catch (IOException expected) { }
    }

    private static void metadataDeadline() throws IOException {
        // Continuously trickling stream (1 byte per read) must fail at the overall deadline
        // instead of reading the full 64 KiB metadata slice.
        final long[] now = {1_000_000_000L};
        final int[] reads = {0};
        InputStream trickle = new InputStream() {
            @Override public int read() {
                reads[0]++;
                now[0] += 5_000_000L;  // 5 ms per byte
                return 0x42;
            }
            @Override public int read(byte[] b, int off, int len) {
                b[off] = (byte) read();
                return 1;
            }
        };
        try {
            FirmwareRange.metadata(trickle, 65536, now[0] + 20_000_000L, () -> now[0]);
            throw new AssertionError("trickling metadata stream outlived deadline");
        } catch (IOException expected) {
            if (reads[0] != 4) throw new AssertionError("expected 4 reads before 20 ms expiry, got " + reads[0]);
        }

        // Real-clock check with a stream delivering small chunks continuously.
        InputStream slowReal = new InputStream() {
            @Override public int read() { return 1; }
            @Override public int read(byte[] b, int off, int len) throws IOException {
                try { Thread.sleep(5); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                b[off] = 1;
                return 1;
            }
        };
        long start = System.nanoTime();
        try {
            FirmwareRange.metadata(slowReal, 65536, start + 30_000_000L);
            throw new AssertionError("real-clock trickling stream outlived deadline");
        } catch (IOException expected) {
            long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
            if (elapsedMs > 500) throw new AssertionError("trickling stream took too long: " + elapsedMs + " ms");
        }

        // A fast metadata read completing before the deadline succeeds.
        byte[] ok = new byte[] {1, 2, 3, 4};
        if (!Arrays.equals(ok, FirmwareRange.metadata(new ByteArrayInputStream(ok), 4, System.nanoTime() + 5_000_000_000L)))
            throw new AssertionError("fast metadata read failed before deadline");

        // Short metadata stream before deadline still reports EOFException.
        try {
            FirmwareRange.metadata(new ByteArrayInputStream(ok, 0, 3), 4, System.nanoTime() + 5_000_000_000L);
            throw new AssertionError("short stream did not throw EOFException");
        } catch (EOFException expected) { }
    }

    private static void remainingTimeout() throws IOException {
        if (FirmwareRange.remainingTimeoutMs(5000, 0L, 1234L) != 5000)
            throw new AssertionError("unbounded timeout");
        if (FirmwareRange.remainingTimeoutMs(5000, 10_000_000_000L, 9_998_500_000L) != 2)
            throw new AssertionError("clamped timeout");
        if (FirmwareRange.remainingTimeoutMs(5000, 10_000_000_000L, 1_000_000_000L) != 5000)
            throw new AssertionError("capped timeout");
        // Signed nanoTime wrap-around: deadline slightly ahead of Long.MAX_VALUE.
        long nearMax = Long.MAX_VALUE - 5_000_000L;
        if (FirmwareRange.remainingTimeoutMs(5000, nearMax + 10_000_000L, nearMax) != 10)
            throw new AssertionError("wrap-around timeout");
        try {
            FirmwareRange.remainingTimeoutMs(5000, 1000L, 1000L);
            throw new AssertionError("expired timeout accepted");
        } catch (IOException expected) { }
    }
}
