// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Single-range requests and responses used to read the archive and its members. */
final class FirmwareRange {
    private static final Pattern RANGE = Pattern.compile("bytes +([0-9]+)-([0-9]+)/([0-9]+|\\*)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern UNSATISFIED = Pattern.compile("bytes +\\*/([0-9]+)",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern STRONG_ETAG = Pattern.compile("\"[!#-~\\x80-\\xff]*\"");

    // Explicit bounded range header. Some CDN edges and proxies reject suffix ranges
    // (bytes=-N) with HTTP 501 even though Device already pins the archive size.
    static String requestHeader(long from, long to) {
        if (from < 0 || to < from)
            throw new IllegalArgumentException("invalid firmware byte range: " + from + "-" + to);
        return "bytes=" + from + "-" + to;
    }

    // Start offset of the final up-to-maxBytes slice of an archive of known length.
    static long tailStart(long size, int maxBytes) {
        if (size <= 0 || maxBytes <= 0)
            throw new IllegalArgumentException("invalid firmware tail: size=" + size + " max=" + maxBytes);
        return Math.max(0L, size - maxBytes);
    }

    // getHeaderField returns only the last value, even for a repeated field.
    private static String singleHeader(Map<String, List<String>> headers, String name) {
        String value = null;
        for (Map.Entry<String, List<String>> field : headers.entrySet()) {
            if (!name.equalsIgnoreCase(field.getKey())) continue;
            if (value != null || field.getValue().size() != 1) return null;
            value = field.getValue().get(0);
        }
        return value;
    }

    // Ambiguous ranges, like missing ones, neither validate a 206 nor prove on a 416
    // that the archive changed.
    static String singleContentRange(Map<String, List<String>> headers) {
        return singleHeader(headers, "Content-Range");
    }

    // If-Range requires a strong validator (RFC 9110, 13.1.5). A weak tag can turn
    // the next range into a full 200 response even when the archive is unchanged.
    static String strongETag(Map<String, List<String>> headers) {
        String tag = singleHeader(headers, "ETag");
        if (tag == null) return null;
        tag = tag.trim();
        return STRONG_ETAG.matcher(tag).matches() ? tag : null;
    }

    // A different archive is a permanent error. A missing or misplaced range can be retried.
    static boolean sameArchive(String header, long size, long from, long to) throws IOException {
        if (from < 0 || to < from)
            throw new IllegalArgumentException("invalid firmware byte range: " + from + "-" + to);
        Matcher range = RANGE.matcher(header == null ? "" : header.trim());
        if (!range.matches()) throw new IOException("invalid firmware Content-Range");
        try {
            long first = Long.parseLong(range.group(1));
            long last = Long.parseLong(range.group(2));
            // Only a valid range can establish a different archive length (RFC 9110, 14.4).
            if (last < first) throw new IOException("invalid firmware Content-Range");
            if (!"*".equals(range.group(3))) {
                long length = Long.parseLong(range.group(3));
                if (length <= last) throw new IOException("invalid firmware Content-Range");
                if (length != size) return false;
            }
            if (first != from || last != to)
                throw new IOException("unexpected firmware byte range");
            return true;
        } catch (NumberFormatException e) {
            throw new IOException("invalid firmware Content-Range", e);
        }
    }

    // On HTTP 416, RFC 9110 Content-Range: bytes */TOTAL with TOTAL != size proves the archive changed.
    static boolean unsatisfiedSameArchive(String header, long size) {
        Matcher range = UNSATISFIED.matcher(header == null ? "" : header.trim());
        if (!range.matches()) return true;
        try {
            return Long.parseLong(range.group(1)) == size;
        } catch (NumberFormatException e) {
            return true;
        }
    }

    // Remaining socket timeout in milliseconds clamped to an overall nanoTime deadline.
    // deadlineNanos == 0 means unbounded.
    static int remainingTimeoutMs(int maxMs, long deadlineNanos, long nowNanos) throws IOException {
        if (deadlineNanos == 0) return maxMs;
        long remainingNanos = deadlineNanos - nowNanos;
        if (remainingNanos <= 0) throw new IOException("firmware download timed out");
        long remainingMs = (remainingNanos + 999_999L) / 1_000_000L;
        return (int) Math.min(maxMs, Math.max(1L, remainingMs));
    }

    // Only for fixed-size archive metadata. A short read must reach the network retry
    // path before the ZIP parser can mistake it for a malformed archive.
    static byte[] metadata(InputStream in, int count) throws IOException {
        return metadata(in, count, 0L, System::nanoTime);
    }

    static byte[] metadata(InputStream in, int count, long deadlineNanos) throws IOException {
        return metadata(in, count, deadlineNanos, System::nanoTime);
    }

    static byte[] metadata(InputStream in, int count, long deadlineNanos, LongSupplier clock) throws IOException {
        byte[] data = new byte[count];
        int offset = 0;
        while (offset < count) {
            if (deadlineNanos != 0 && deadlineNanos - clock.getAsLong() <= 0)
                throw new IOException("firmware download timed out");
            int n = in.read(data, offset, count - offset);
            if (n < 0) throw new EOFException();
            offset += n;
        }
        if (deadlineNanos != 0 && deadlineNanos - clock.getAsLong() <= 0)
            throw new IOException("firmware download timed out");
        return data;
    }

    static final class ZipEntryInfo {
        final String name;
        final int method;
        final long crc;
        final long size;
        final long compressedSize;
        final long header;

        ZipEntryInfo(String name, int method, long crc, long size, long compressedSize, long header) {
            this.name = name;
            this.method = method;
            this.crc = crc;
            this.size = size;
            this.compressedSize = compressedSize;
            this.header = header;
        }
    }

    /** Offset of the ZIP end-of-central-directory record whose comment ends at tail.limit(), or -1. */
    static int findEocd(ByteBuffer tail) {
        ByteBuffer b = tail.duplicate().order(ByteOrder.LITTLE_ENDIAN);
        int len = b.limit();
        for (int i = len - 22; i >= 0; i--) {
            if (b.getInt(i) == 0x06054b50) {
                int commentLen = b.getShort(i + 20) & 0xffff;
                if (i + 22 + commentLen == len) return i;
            }
        }
        return -1;
    }

    /**
     * Parses central-directory entries matching {@code wanted} while validating every entry's
     * name, extra, ZIP64 extra, and comment bounds inside {@code cd}.
     */
    static List<ZipEntryInfo> parseCentralDirectory(ByteBuffer cd, long archiveSize, Set<String> wanted)
            throws IOException {
        ByteBuffer b = cd.duplicate().order(ByteOrder.LITTLE_ENDIAN);
        int limit = b.limit();
        List<ZipEntryInfo> out = new ArrayList<>();
        int p = 0;
        while (p + 46 <= limit && b.getInt(p) == 0x02014b50) {
            int method = b.getShort(p + 10) & 0xffff;
            long crc = b.getInt(p + 16) & 0xffffffffL;
            long compressedSize = b.getInt(p + 20) & 0xffffffffL;
            long size = b.getInt(p + 24) & 0xffffffffL;
            int nameLen = b.getShort(p + 28) & 0xffff;
            int extraLen = b.getShort(p + 30) & 0xffff;
            int commentLen = b.getShort(p + 32) & 0xffff;
            long header = b.getInt(p + 42) & 0xffffffffL;
            long entryLen = 46L + nameLen + extraLen + commentLen;
            if (entryLen > limit - p) throw new IOException("truncated ZIP central directory entry");
            int nameStart = p + 46;
            int extraStart = nameStart + nameLen;
            int extraEnd = extraStart + extraLen;
            String name;
            if (b.hasArray()) {
                name = new String(b.array(), b.arrayOffset() + nameStart, nameLen, StandardCharsets.UTF_8);
            } else {
                byte[] nameBytes = new byte[nameLen];
                ByteBuffer slice = b.duplicate();
                slice.position(nameStart);
                slice.get(nameBytes);
                name = new String(nameBytes, StandardCharsets.UTF_8);
            }
            // The ZIP64 extra field holds, in this order, those of the three that did not fit.
            for (int e = extraStart; e < extraEnd; ) {
                if (extraEnd - e < 4) throw new IOException("truncated ZIP extra field");
                int id = b.getShort(e) & 0xffff;
                int len = b.getShort(e + 2) & 0xffff;
                if (len > extraEnd - (e + 4)) throw new IOException("truncated ZIP extra field");
                if (id == 1) {
                    int f = e + 4;
                    int fieldEnd = f + len;
                    if (size == 0xffffffffL) {
                        if (fieldEnd - f < 8) throw new IOException("truncated ZIP64 extra field");
                        size = b.getLong(f);
                        f += 8;
                    }
                    if (compressedSize == 0xffffffffL) {
                        if (fieldEnd - f < 8) throw new IOException("truncated ZIP64 extra field");
                        compressedSize = b.getLong(f);
                        f += 8;
                    }
                    if (header == 0xffffffffL) {
                        if (fieldEnd - f < 8) throw new IOException("truncated ZIP64 extra field");
                        header = b.getLong(f);
                    }
                }
                e += 4 + len;
            }
            if (wanted.contains(name)) {
                if (size < 0 || compressedSize < 0 || header < 0 || archiveSize < 30 || header > archiveSize - 30)
                    throw new IOException("invalid ZIP64 bounds for " + name);
                out.add(new ZipEntryInfo(name, method, crc, size, compressedSize, header));
            }
            p += (int) entryLen;
        }
        return out;
    }

    /** Start offset of a member's compressed bytes after verifying its local header and payload fit in archiveSize. */
    static long memberDataOffset(ByteBuffer localHeader, long headerOffset, long compressedSize, long archiveSize)
            throws IOException {
        ByteBuffer h = localHeader.duplicate().order(ByteOrder.LITTLE_ENDIAN);
        if (h.limit() < 30 || h.getInt(0) != 0x04034b50)
            throw new IOException("bad local header");
        int nameLen = h.getShort(26) & 0xffff;
        int extraLen = h.getShort(28) & 0xffff;
        long localLen = 30L + nameLen + extraLen;
        if (headerOffset < 0 || compressedSize < 0 || headerOffset > archiveSize
                || localLen > archiveSize - headerOffset)
            throw new IOException("local header outside archive");
        long data = headerOffset + localLen;
        if (compressedSize > archiveSize - data)
            throw new IOException("member data outside archive");
        return data;
    }
}
