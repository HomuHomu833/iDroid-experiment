// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.util.Arrays;

/**
 * Unit tests for {@link BluetoothSbc}:
 * - Header validation (sync byte, format/rate/joint-stereo, bitpool range, buffer bounds)
 * - CRC-8 verification and ensuring invalid frames do not mutate filter history
 * - Bitpool allocation edge cases (minimum, typical, maximum 255, all-zero scale factors)
 * - Stereo and joint-stereo frame decoding (44.1 kHz and 48 kHz)
 * - Output clamping, determinism across fresh instances, and multi-frame history progression
 */
public final class BluetoothSbcTest {
    private static int checks;
    private static int failures;

    private static void check(boolean ok, String what) {
        checks++;
        if (!ok) {
            System.err.println("FAIL " + what);
            failures++;
        } else {
            System.out.println("ok " + what);
        }
    }

    // Independent CRC-8 (polynomial 0x1d, init 0x0f) per A2DP 1.4.1 Appendix B.
    private static int crc8(byte[] data, int pos, int headerLen, boolean joint) {
        int crc = 0x0f;
        crc = crcStep(crc, data[pos + 1] & 0xff);
        crc = crcStep(crc, data[pos + 2] & 0xff);
        if (joint) {
            crc = crcStep(crc, data[pos + 4] & 0xff);
        }
        int scaleStart = pos + headerLen - 8;
        for (int i = 0; i < 8; i++) {
            crc = crcStep(crc, data[scaleStart + i] & 0xff);
        }
        return crc & 0xff;
    }

    private static int crcStep(int crc, int octet) {
        crc ^= octet;
        for (int i = 0; i < 8; i++) {
            if ((crc & 0x80) != 0) {
                crc = ((crc << 1) ^ 0x1d) & 0xff;
            } else {
                crc = (crc << 1) & 0xff;
            }
        }
        return crc;
    }

    private static byte[] buildFrame(int rate, boolean joint, int pool, int joinMask,
                                     int[] scaleFactors, int payloadFill) {
        int header = joint ? 13 : 12;
        byte[] frame = new byte[header + 2 * pool];
        int format = (rate == 44100 ? 0xb9 : 0xf9) | (joint ? 4 : 0);
        frame[0] = (byte) 0x9c;
        frame[1] = (byte) format;
        frame[2] = (byte) pool;
        if (joint) {
            frame[4] = (byte) joinMask;
        }
        int sfOff = header - 8;
        for (int i = 0; i < 8; i++) {
            int s0 = scaleFactors != null ? (scaleFactors[2 * i] & 0xf) : 0;
            int s1 = scaleFactors != null ? (scaleFactors[2 * i + 1] & 0xf) : 0;
            frame[sfOff + i] = (byte) ((s0 << 4) | s1);
        }
        frame[3] = (byte) crc8(frame, 0, header, joint);
        Arrays.fill(frame, header, frame.length, (byte) payloadFill);
        return frame;
    }

    private static boolean allZero(short[] pcm) {
        for (short s : pcm) if (s != 0) return false;
        return true;
    }

    private static void testHeaderAndBoundsValidation() {
        BluetoothSbc dec = new BluetoothSbc(48000, false, 2, 53);
        short[] pcm = new short[256];
        int[] sf = new int[16];
        Arrays.fill(sf, 4);
        byte[] good = buildFrame(48000, false, 32, 0, sf, 0x55);

        check(dec.decode(good, -1, pcm, 0) == -1, "negative input pos rejected");
        check(dec.decode(good, good.length, pcm, 0) == -1, "pos at end rejected");
        check(dec.decode(good, good.length - 5, pcm, 0) == -1, "truncated header rejected");
        check(dec.decode(good, 0, pcm, -1) == -1, "negative pcm offset rejected");
        check(dec.decode(good, 0, pcm, 1) == -1, "insufficient pcm capacity rejected");
        check(dec.decode(good, 0, new short[255], 0) == -1, "short pcm buffer rejected");

        byte[] badSync = good.clone();
        badSync[0] = (byte) 0x9d;
        check(dec.decode(badSync, 0, pcm, 0) == -1, "bad sync byte rejected");

        byte[] wrongRate = buildFrame(44100, false, 32, 0, sf, 0x55);
        check(dec.decode(wrongRate, 0, pcm, 0) == -1, "wrong sample rate rejected");

        byte[] wrongMode = buildFrame(48000, true, 32, 0xfe, sf, 0x55);
        check(dec.decode(wrongMode, 0, pcm, 0) == -1, "wrong joint-stereo mode rejected");

        byte[] tooLowPool = buildFrame(48000, false, 1, 0, sf, 0);
        check(dec.decode(tooLowPool, 0, pcm, 0) == -1, "bitpool below minPool rejected");

        byte[] tooHighPool = buildFrame(48000, false, 54, 0, sf, 0);
        check(dec.decode(tooHighPool, 0, pcm, 0) == -1, "bitpool above maxPool rejected");

        byte[] truncatedPayload = Arrays.copyOf(good, good.length - 1);
        check(dec.decode(truncatedPayload, 0, pcm, 0) == -1, "truncated payload rejected");

        byte[] badCrc = good.clone();
        badCrc[3] ^= 1;
        check(dec.decode(badCrc, 0, pcm, 0) == -1, "corrupted CRC rejected");

        byte[] badScaleCrc = good.clone();
        badScaleCrc[5] ^= 0x10;
        check(dec.decode(badScaleCrc, 0, pcm, 0) == -1, "modified scale factor without CRC update rejected");
    }

    private static void testBadFrameDoesNotMutateHistory() {
        int[] sf = new int[16];
        Arrays.fill(sf, 8);
        byte[] primer = buildFrame(48000, true, 32, 0xfe, sf, 0x55);
        byte[] good = buildFrame(48000, true, 32, 0xfe, sf, 0xaa);
        byte[] badCrc = good.clone();
        badCrc[3] ^= 0x5a;

        BluetoothSbc clean = new BluetoothSbc(48000, true, 2, 53);
        BluetoothSbc withBad = new BluetoothSbc(48000, true, 2, 53);
        short[] pcmClean = new short[256];
        short[] pcmBad = new short[256];

        // Prime both decoders with non-zero history so clearing history would be detected.
        check(clean.decode(primer, 0, pcmClean, 0) == primer.length &&
              withBad.decode(primer, 0, pcmBad, 0) == primer.length &&
              !allZero(pcmBad), "both instances primed with non-zero history");
        short[] sentinel = pcmBad.clone();

        check(withBad.decode(badCrc, 0, pcmBad, 0) == -1, "bad joint frame rejected");
        check(Arrays.equals(pcmBad, sentinel), "rejected frame leaves output buffer untouched");
        check(clean.decode(good, 0, pcmClean, 0) == good.length, "clean instance decodes good frame");
        check(withBad.decode(good, 0, pcmBad, 0) == good.length, "other instance decodes good frame");
        check(Arrays.equals(pcmClean, pcmBad), "rejected frame did not pollute or clear filter history");
    }

    private static void testBitpoolExtremesAndZeroScales() {
        int[] zeroSf = new int[16];
        BluetoothSbc dec = new BluetoothSbc(44100, false, 2, 255);
        short[] pcm = new short[256];

        byte[] minFrame = buildFrame(44100, false, 2, 0, zeroSf, 0);
        check(dec.decode(minFrame, 0, pcm, 0) == minFrame.length, "bitpool=2 with zero scales decodes");

        byte[] maxFrame = buildFrame(44100, false, 255, 0, zeroSf, 0x77);
        check(dec.decode(maxFrame, 0, pcm, 0) == maxFrame.length, "bitpool=255 with zero scales terminates and decodes");

        int[] maxSf = new int[16];
        Arrays.fill(maxSf, 15);
        byte[] maxLoud = buildFrame(44100, false, 255, 0, maxSf, 0xff);
        check(dec.decode(maxLoud, 0, pcm, 0) == maxLoud.length, "bitpool=255 with max scales decodes without overflow");

        // Ensure output contains clamped samples rather than wrap-around noise.
        boolean sawNonZero = false;
        boolean sawClamp = false;
        for (short s : pcm) {
            if (s != 0) sawNonZero = true;
            if (s == Short.MAX_VALUE || s == Short.MIN_VALUE) sawClamp = true;
        }
        check(sawNonZero && sawClamp, "high-scale frame produces clamped non-zero PCM");
    }

    private static void testStereoJointAndMultiFrameOffsets() {
        int[] sf = new int[16];
        for (int i = 0; i < 16; i++) sf[i] = (i % 7) + 2;

        byte[] frame1 = buildFrame(48000, true, 36, 0xfe, sf, 0x6b);
        byte[] frame2 = buildFrame(48000, true, 36, 0x02, sf, 0x39);
        byte[] stream = new byte[5 + frame1.length + frame2.length];
        System.arraycopy(frame1, 0, stream, 5, frame1.length);
        System.arraycopy(frame2, 0, stream, 5 + frame1.length, frame2.length);

        short[] pcm = new short[512];
        BluetoothSbc dec = new BluetoothSbc(48000, true, 2, 53);
        int next = dec.decode(stream, 5, pcm, 0);
        check(next == 5 + frame1.length, "first frame returns exact end offset");
        short[] firstSlice = Arrays.copyOfRange(pcm, 0, 256);
        int end = dec.decode(stream, next, pcm, 256);
        check(end == stream.length, "second frame returns exact end offset");
        check(Arrays.equals(firstSlice, Arrays.copyOfRange(pcm, 0, 256)) &&
              !allZero(Arrays.copyOfRange(pcm, 256, 512)),
              "second frame writes at offset 256 without overwriting first frame");

        // Fresh decoder with identical stream must match bit-for-bit.
        BluetoothSbc dec2 = new BluetoothSbc(48000, true, 2, 53);
        short[] pcm2 = new short[512];
        int n1 = dec2.decode(stream, 5, pcm2, 0);
        int n2 = dec2.decode(stream, n1, pcm2, 256);
        check(n2 == stream.length && Arrays.equals(pcm, pcm2), "decoding is deterministic across instances");

        // Feeding frame2 as the very first frame should differ because history differs.
        BluetoothSbc fresh = new BluetoothSbc(48000, true, 2, 53);
        short[] freshPcm = new short[256];
        check(fresh.decode(frame2, 0, freshPcm, 0) == frame2.length, "fresh decode of frame2 succeeds");
        boolean differs = false;
        for (int i = 0; i < 256; i++) {
            if (freshPcm[i] != pcm[256 + i]) {
                differs = true;
                break;
            }
        }
        check(differs, "second frame output reflects prior polyphase filter history");
    }

    private static void testJointStereoLsbBitIgnored() {
        int[] sf = {12, 11, 10, 9, 8, 7, 15, 14, 10, 9, 8, 7, 6, 5, 13, 12};
        byte[] fEven = buildFrame(48000, true, 48, 0xaa, sf, 0x6b);
        byte[] fOdd = buildFrame(48000, true, 48, 0xab, sf, 0x6b);
        BluetoothSbc d1 = new BluetoothSbc(48000, true, 2, 53);
        BluetoothSbc d2 = new BluetoothSbc(48000, true, 2, 53);
        short[] p1 = new short[256];
        short[] p2 = new short[256];
        check(d1.decode(fEven, 0, p1, 0) == fEven.length &&
              d2.decode(fOdd, 0, p2, 0) == fOdd.length &&
              !allZero(p1) &&
              Arrays.equals(p1, p2), "joint-stereo RFA LSB bit is ignored");
    }

    private static void testDifferentRateFormatAcceptedOnlyByMatchingDecoder() {
        int[] sf = new int[16];
        Arrays.fill(sf, 5);
        byte[] f441 = buildFrame(44100, false, 28, 0, sf, 0x12);
        byte[] f480 = buildFrame(48000, false, 28, 0, sf, 0x12);
        BluetoothSbc d441 = new BluetoothSbc(44100, false, 2, 53);
        BluetoothSbc d480 = new BluetoothSbc(48000, false, 2, 53);
        short[] pcm = new short[256];
        check(d441.decode(f441, 0, pcm, 0) == f441.length, "44.1 kHz decoder accepts 44.1 kHz frame");
        check(d441.decode(f480, 0, pcm, 0) == -1, "44.1 kHz decoder rejects 48 kHz frame");
        check(d480.decode(f480, 0, pcm, 0) == f480.length, "48 kHz decoder accepts 48 kHz frame");
        check(d480.decode(f441, 0, pcm, 0) == -1, "48 kHz decoder rejects 44.1 kHz frame");
    }

    public static void main(String[] args) {
        testHeaderAndBoundsValidation();
        testBadFrameDoesNotMutateHistory();
        testBitpoolExtremesAndZeroScales();
        testStereoJointAndMultiFrameOffsets();
        testJointStereoLsbBitIgnored();
        testDifferentRateFormatAcceptedOnlyByMatchingDecoder();
        if (failures != 0) {
            System.err.println(failures + " failure(s) out of " + checks + " checks");
            System.exit(1);
        }
        System.out.println("BluetoothSbcTest: " + checks + "/" + checks + " checks passed");
    }
}
