// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Run with compiled panel classes and android.jar on the class path. */
public final class CompanionRemoteTest {
    private static final int POWER = 0x57504449, CLOCK = 0x53544449;
    private static final int FRAME = 0x42464449, RATE = 0x52534449;
    private static final int NEWER = 0x5A5A4449;  // "IDZZ": a record no build knows
    private static int count;

    private static void check(boolean condition) {
        if (!condition) throw new AssertionError("case " + count);
    }

    private static byte[] records(int... words) {
        ByteBuffer bytes = ByteBuffer.allocate(4 * words.length).order(ByteOrder.LITTLE_ENDIAN);
        for (int word : words) bytes.putInt(word);
        return bytes.array();
    }

    // An expected value of -1 requires an error. Check the actual bytes even on
    // disconnect: losing a reply must never result in another button press.
    private static void run(int usage, int expected, boolean press, boolean timeout, byte[] bytes) throws IOException {
        count++;
        java.io.InputStream input = new java.io.FilterInputStream(new ByteArrayInputStream(bytes)) {
            @Override public int read(byte[] b, int off, int len) throws IOException {
                int n = super.read(b, off, Math.min(3, len));
                if (timeout && n < 0) throw new SocketTimeoutException();
                return n;
            }
        };
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            int result = CompanionRemote.exchange(input, output, usage);
            check(expected >= 0 && result == expected);
        } catch (IOException failure) {
            if (expected >= 0) throw failure;
        }
        byte[] request = press ? records(0x504E4449, 1, 0, 0, 0,
                0x594B4449, 12, usage, 1, 0, 0x594B4449, 12, usage, 0, 0, CLOCK, 0, 0, 0, 0)
                : records(0x504E4449, 1, 0, 0, 0);
        check(Arrays.equals(request, output.toByteArray()));
    }

    public static void main(String[] args) throws IOException {
        for (int usage : new int[]{0, 0x30, 0x40}) {
            run(usage, -1, false, false, records(0, 1, 60, 0));
            run(usage, -1, false, false, records(POWER, 2, 60, 0));
            run(usage, -1, false, false, new byte[15]);
            for (int power : new int[]{0, 1}) {
                run(usage, power, usage != 0, true, records(POWER, power, 60, 0, CLOCK, 27, 1, 0));
            }
            if (usage == 0) continue;
            run(usage, -1, true, true, records(POWER, 0, 60, 0, POWER, 1, 60, 0));
            run(usage, -1, true, true, records(POWER, 1, 60, 0));
            // A complete ACK is still valid if the sleeping peer closes before waking.
            run(usage, 0, true, false, records(POWER, 0, 60, 0, CLOCK, 1, 0, 0));
            // EOF before the ACK, or in the middle of a subsequent record, is not clean.
            run(usage, -1, true, false, records(POWER, 0, 60, 0));
            run(usage, -1, true, false, records(POWER, 0, 60, 0, CLOCK, 1, 0, 0, POWER));
            run(usage, -1, true, false, records(POWER, 1, 60, 0, FRAME, 1, 1, 0));
            run(usage, -1, true, false, records(POWER, 0, 60, 0, CLOCK, 1, 1, 0, CLOCK, 2, 1, 0));
            run(usage, -1, true, false, records(POWER, 1, 60, 0, CLOCK, 1));
            run(usage, -1, true, false, records(POWER, 1, 60, 0, CLOCK, 0, 0, 0));
            run(usage, -1, true, false, records(POWER, 1, 60, 0, CLOCK, 1, 0, 1));
            run(usage, -1, true, false, records(POWER, 1, 60, 0, FRAME, 8192, 8192, 0));
            run(usage, -1, true, false, records(POWER, 0, 60, 0, POWER, 3, 60, 0));
            run(usage, 1, true, false, records(POWER, 0, 60, 0, CLOCK, 1, 0, 0, POWER, 1, 60, 0));
            run(usage, 1, true, false, records(POWER, 0, 60, 0, RATE, 2, 1, 0, FRAME, 2, 1, 0,
                    CLOCK, 0, POWER, 1, 60, 0, CLOCK, 3, 1, 0));
            // A record of a newer ikernel's is passed over. Bytes that are no record are not.
            run(usage, 1, true, false, records(POWER, 0, 60, 0, NEWER, 1, 2, 3, CLOCK, 1, 0, 0, POWER, 1, 60, 0));
            run(usage, -1, true, false, records(POWER, 1, 60, 0, 0x12345678, 0, 0, 0, CLOCK, 1, 0, 0));
        }
        count++;
        check(PanelLink.linkMagic(NEWER) && PanelLink.linkMagic(POWER) && PanelLink.linkMagic(0x30584449));
        check(!PanelLink.linkMagic(0) && !PanelLink.linkMagic(-1) && !PanelLink.linkMagic(0x12345678));
        check(!PanelLink.linkMagic(0x6D644449) && !PanelLink.linkMagic(0x4D444458) && !PanelLink.linkMagic(0x20444449));
        System.out.println(count + " panel protocol cases passed");
    }
}
