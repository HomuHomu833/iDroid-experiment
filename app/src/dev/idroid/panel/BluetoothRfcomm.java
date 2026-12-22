// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;

/**
 * Guest-initiated iAP2 on RFCOMM server channel 1. Frame layout, FCS and
 * control messages follow Bluetooth RFCOMM 1.2 sections 5 and 6. Only the
 * credit-based session used by 24B156 is supported. The owner calls
 * BluetoothSink.receive/close and all accessory callbacks on one thread.
 * Post input and EOF from a reader to that thread with its original GuestPort.
 * Callbacks must not re-enter receive or close.
 */
final class BluetoothRfcomm {
    interface Sender {
        void send(byte[] data) throws IOException;
    }

    interface GuestPort extends Sender {
        // After open returns, report EOF even if the guest has stopped writing.
        void disconnected() throws IOException;
    }

    interface Accessory extends Sender {
        void close();
    }

    interface Factory {
        // Return a new endpoint for each connection. An IOException refuses
        // just this DLCI, leaving the ACL link and audio sink available.
        Accessory open(GuestPort toGuest) throws IOException;
    }

    // BluetoothSocket reads block. Hand complete chunks and finally EOF
    // to the sink thread, including if the accessory disconnects while
    // the guest is idle. A stalled consumer cannot grow this queue.
    static final class Reader implements Runnable {
        private final InputStream input;
        private final GuestPort port;
        private final ArrayBlockingQueue<byte[]> chunks = new ArrayBlockingQueue<>(32);
        private volatile boolean eof;
        private boolean notified;

        Reader(InputStream input, GuestPort port) {
            this.input = input;
            this.port = port;
        }

        @Override public void run() {
            byte[] buf = new byte[1024];
            try {
                for (int n; (n = input.read(buf)) > 0; )
                    if (!chunks.offer(Arrays.copyOf(buf, n))) break;
            } catch (IOException | RuntimeException ignored) {
            } finally {
                eof = true;
            }
        }

        void pump() throws IOException {
            if (notified) return;
            boolean ended = eof;
            byte[] data;
            for (int i = 0; i < 32 && (data = chunks.poll()) != null; ++i) port.send(data);
            if (ended && chunks.isEmpty()) {
                notified = true;
                port.disconnected();
            }
        }
    }

    private static final int DLCI = 2;  // channel 1, opened by the initiator
    private static final int SABM = 0x3f, UA = 0x73, DM = 0x1f, DISC = 0x53, UIH = 0xef;
    private static final int MAX_PENDING = 65536;
    private final Factory factory;
    private final Sender output;
    private boolean control, sentStatus, ready;
    private int frameSize, credits;
    private Port port;

    BluetoothRfcomm(Factory factory, Sender output) {
        this.factory = factory;
        this.output = output;
    }

    private static void require(boolean valid) throws IOException {
        if (!valid) throw new IOException("Invalid RFCOMM packet");
    }

    private static int fcs(byte[] frame, int length) {
        int crc = 255;
        for (int i = 0; i < length; ++i) {
            crc ^= frame[i] & 255;
            for (int bit = 0; bit < 8; ++bit)
                crc = (crc >>> 1) ^ ((crc & 1) != 0 ? 0xe0 : 0);
        }
        return 255 - crc;
    }

    // The responder sets C/R on replies (UA, DM), clears it on commands.
    private void send(int dlci, int type, byte... data) throws IOException {
        boolean uih = (type & ~16) == UIH;
        boolean grant = type == (UIH | 16);
        int length = data.length - (grant ? 1 : 0);
        int header = length < 128 ? 3 : 4;
        byte[] frame = new byte[header + data.length + 1];
        frame[0] = (byte) (dlci << 2 | (type == UA || type == DM ? 3 : 1));
        frame[1] = (byte) type;
        frame[2] = (byte) (length << 1 | (header == 3 ? 1 : 0));
        if (header == 4) frame[3] = (byte) (length >> 7);
        System.arraycopy(data, 0, frame, header, data.length);
        frame[frame.length - 1] = (byte) fcs(frame, uih ? 2 : header);
        output.send(frame);
    }

    // The ACL link may outlive several sessions. A previous reader must
    // never deliver its bytes to the next occupant of this DLCI.
    private final class Port implements GuestPort {
        final Thread owner = Thread.currentThread();
        final ArrayDeque<byte[]> pending = new ArrayDeque<>();
        Accessory accessory;
        int queued;

        private void checkOwner() throws IOException {
            if (Thread.currentThread() != owner) throw new IOException("Wrong RFCOMM thread");
        }

        @Override public void disconnected() throws IOException {
            checkOwner();
            if (port != this) return; // duplicate EOF or a previous connection
            if (accessory == null) throw new IOException("RFCOMM port still opening");
            closePort();
            BluetoothRfcomm.this.send(DLCI, DISC);
        }

        @Override public void send(byte[] data) throws IOException {
            checkOwner();
            if (port != this) throw new IOException("RFCOMM port closed");
            if (data.length > MAX_PENDING - queued) throw new IOException("RFCOMM queue full");
            for (int at = 0; at < data.length; at += frameSize)
                pending.add(Arrays.copyOfRange(data, at, Math.min(at + frameSize, data.length)));
            queued += data.length;
            drain();
        }

        void drain() throws IOException {
            while (ready && credits > 0 && !pending.isEmpty()) {
                byte[] chunk = pending.remove();
                queued -= chunk.length;
                --credits;
                BluetoothRfcomm.this.send(DLCI, UIH, chunk);
            }
        }
    }

    private boolean openPort() {
        Port next = new Port();
        port = next;
        try {
            next.accessory = factory.open(next);
            return next.accessory != null;
        } catch (IOException unavailable) {
            return false;
        } finally {
            if (next.accessory == null) closePort();
        }
    }

    private void closePort() {
        Port old = port;
        port = null;
        sentStatus = ready = false;
        frameSize = credits = 0;
        if (old != null) {
            old.pending.clear();
            if (old.accessory != null) old.accessory.close();
        }
    }

    void close() {
        control = false;
        closePort();
    }

    private void command(byte[] data, int mtu) throws IOException {
        require(data.length >= 2 && (data[1] & 255) == ((data.length - 2) << 1 | 1));
        int type = data[0] & 255;
        if (type == 0x83) { // PN: negotiate credits and the maximum information field.
            require(port == null && data.length == 10 && data[2] == DLCI && (data[3] & 255) == 0xf0);
            int size = (data[6] & 255) | ((data[7] & 255) << 8);
            require(size >= 23);
            frameSize = Math.min(size, Math.min(200, mtu - 5));
            credits = data[9] & 7;
            send(0, UIH, (byte) 0x81, (byte) 17, (byte) DLCI, (byte) 0xe0, data[4],
                    (byte) 0, (byte) frameSize, (byte) 0, (byte) 0, (byte) 7);
        } else if (type == 0xe3 || type == 0xe1) { // MSC and its response
            require(port != null && data.length == 4 && data[2] == (DLCI << 2 | 3));
            if (type == 0xe3) {
                data[0] = (byte) 0xe1;
                send(0, UIH, data);
                send(0, UIH, (byte) 0xe3, (byte) 5, data[2], (byte) 0x8d);
                sentStatus = true;
            } else {
                require(sentStatus);
                ready = true;
                port.drain();
            }
        } else if ((type & 2) != 0) {
            send(0, UIH, (byte) 0x11, (byte) 3, data[0]); // NSC
        }
    }

    void receive(byte[] frame, int mtu) throws IOException {
        require(frame.length >= 4 && (frame[0] & 1) != 0);
        int dlci = (frame[0] & 255) >>> 2;
        int type = frame[1] & 255;
        int header = (frame[2] & 1) != 0 ? 3 : 4;
        int size = (frame[2] & 255) >>> 1;
        if (header == 4) size |= (frame[3] & 255) << 7;
        boolean grant = type == (UIH | 16) && dlci == DLCI;
        int start = header + (grant ? 1 : 0);
        require(start + size + 1 == frame.length);
        require(fcs(frame, (type & ~16) == UIH ? 2 : header) == (frame[frame.length - 1] & 255));
        if ((frame[0] & 2) == 0) {
            require(dlci == DLCI && size == 0 && (type == UA || type == DM));
            return; // response to our DISC
        }
        if (type == SABM || type == DISC) {
            require(size == 0);
            if (dlci == 0) {
                if (type == DISC) close();
                else control = true;
            } else if (dlci != DLCI || !control || frameSize == 0) {
                send(dlci, DM);
                return;
            } else if (type == DISC) {
                closePort();
            } else if (port == null && !openPort()) {
                send(dlci, DM);
                return;
            }
            send(dlci, UA);
        } else if (type == UIH && dlci == 0 && control) {
            command(Arrays.copyOfRange(frame, start, start + size), mtu);
        } else if ((type == UIH || grant) && dlci == DLCI && port != null) {
            // Credits can arrive before MSC completes. Do not deliver bytes
            // in either direction until the peer has acknowledged our status.
            require(size <= frameSize && (size == 0 || ready));
            if (grant) {
                credits = Math.min(255, credits + (frame[header] & 255));
                port.drain();
            }
            if (size > 0) {
                Port current = port;
                try {
                    current.accessory.send(Arrays.copyOfRange(frame, start, start + size));
                } catch (IOException disconnected) {
                    current.disconnected();
                    return;
                }
                if (port == current) send(dlci, UIH | 16, (byte) 1);
            }
        } else {
            send(dlci, DM);
        }
    }
}
