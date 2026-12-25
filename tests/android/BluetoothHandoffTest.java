// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class BluetoothHandoffTest {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError();
    }

    private static byte[] join(byte[]... parts) {
        int n = 0;
        for (byte[] part : parts) n += part.length;
        ByteBuffer b = ByteBuffer.allocate(n);
        for (byte[] part : parts) b.put(part);
        return b.array();
    }

    private static byte[] param(int id, byte[] value) {
        int n = 4 + value.length;
        return ByteBuffer.allocate(n).putShort((short) n).putShort((short) id).put(value).array();
    }

    private static byte[] text(String value) {
        return (value + "\0").getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] message(int id, byte[] body) {
        int n = body.length + 6;
        return ByteBuffer.allocate(n).putShort((short) 0x4040).putShort((short) n).putShort((short) id)
                .put(body).array();
    }

    private static byte checksum(byte[] bytes) {
        byte sum = 0;
        for (byte b : bytes) sum -= b;
        return sum;
    }

    private static byte[] packet(byte[] payload) {
        byte[] header = ByteBuffer.allocate(8).putShort((short) 0xff5a).putShort((short) (payload.length + 10))
                .putInt(0x40010001).array();
        return join(header, new byte[]{checksum(header)}, payload, new byte[]{checksum(payload)});
    }

    private static void routeBoundaries() {
        for (String invalid : new String[]{null, "", "radio.invalid", "2001:db8::1", "::ffff:192.0.2.1",
                "192.0.2", "192..2.1", "192.0.2.", "192.0.2.1.", "192.0.2.1:80", " 192.0.2.1",
                "192.0.2.1\n", "192.0.002.1", "192.0.2.+1", "192.0.2.-1", "192.0.2.\u0661",
                "192.0.2.256", "0.1.2.3", "127.0.0.2", "224.0.0.1", "240.0.0.1", "255.255.255.255"})
            if (CarPlayRoute.ipv4(invalid) != null) throw new AssertionError("accepted " + invalid);
        check(Arrays.equals(CarPlayRoute.ipv4("223.255.255.254"), new byte[]{(byte) 223, -1, -1, -2}));
        byte[] local = CarPlayRoute.ipv4("192.0.2.129"), peer = CarPlayRoute.ipv4("192.0.2.130");
        for (int prefix : new int[]{-1, 0, 32, 33})
            check(!CarPlayRoute.onLink(local, prefix, peer));
        for (byte[] invalid : new byte[][]{null, new byte[3], new byte[16], {(byte) 224, 0, 0, 1}}) {
            check(!CarPlayRoute.onLink(invalid, 1, peer));
            check(!CarPlayRoute.onLink(local, 1, invalid));
        }
        check(CarPlayRoute.onLink(local, 1, peer));
        check(!CarPlayRoute.onLink(local, 24, local.clone()));
        check(CarPlayRoute.onLink(local, 30, peer));
        for (String excluded : new String[]{"192.0.2.128", "192.0.2.131", "192.0.2.133"}) {
            byte[] address = CarPlayRoute.ipv4(excluded);
            check(!CarPlayRoute.onLink(local, 30, address));
            check(!CarPlayRoute.onLink(address, 30, local));
        }
        // Both point-to-point endpoints are usable. The previous peer is
        // now in the next pair and must not survive the prefix change.
        byte[] other = CarPlayRoute.ipv4("192.0.2.128");
        check(CarPlayRoute.onLink(local, 31, other) && CarPlayRoute.onLink(other, 31, local));
        check(!CarPlayRoute.onLink(local, 31, peer));
        check(CarPlayRoute.onLink(CarPlayRoute.ipv4("192.0.2.255"), 23, CarPlayRoute.ipv4("192.0.3.0")));
    }

    private static void channels() {
        int[][] known = {{1, 2412}, {6, 2437}, {13, 2472}, {14, 2484}, {32, 5160}, {36, 5180}, {149, 5745},
                {177, 5885}, {-1, 0}, {0, 0}, {15, 0}, {31, 0}, {178, 0}, {255, 0}};
        for (int[] pair : known) check(CarPlayRoute.frequency(pair[0]) == pair[1]);
    }

    private static byte[] session(String host, int port) {
        byte[] address = host == null ? new byte[0] : param(3, text(host));
        byte[] endpoint = port < 0 ? new byte[0] : param(2, ByteBuffer.allocate(4).putInt(port).array());
        byte[] group = param(1, join(param(0, text("Synthetic radio")), param(1, text("test-only")),
                address, param(4, new byte[]{2})));
        return packet(message(0x4301, join(group, endpoint)));
    }

    private static void sessionBoundaries() {
        List<String> endpoints = new ArrayList<>();
        int[] incompleteCalls = new int[1];
        BluetoothHandoff.Target target = (ssid, password, host, port) -> {
            if (host == null || port == 0) ++incompleteCalls[0];
            else endpoints.add(host + ":" + port);
        };
        BluetoothHandoff first = new BluetoothHandoff(target);
        first.accept(session("192.0.2.10", 1));
        // Incomplete direct 0x4301 announcements must produce no callback and never enter factory handoff.
        first.accept(session("192.0.2.11", -1));
        first.accept(session(null, 443));
        first.accept(session("radio.invalid", 443));
        first.accept(session("127.0.0.1", 443));
        first.accept(session("192.0.2.11", 0));
        first.accept(session("192.0.2.11", 65536));
        check(incompleteCalls[0] == 0);
        check(endpoints.equals(Arrays.asList("192.0.2.10:1")));

        // A new RFCOMM port must not complete a packet started on the old one.
        byte[] next = session("198.51.100.17", 65535);
        first.accept(Arrays.copyOf(next, next.length - 1));
        BluetoothHandoff second = new BluetoothHandoff(target);
        second.accept(new byte[]{next[next.length - 1]});
        check(endpoints.size() == 1);
        second.accept(next);
        check(endpoints.equals(Arrays.asList("192.0.2.10:1", "198.51.100.17:65535")));
    }

    public static void main(String[] args) {
        routeBoundaries();
        channels();
        sessionBoundaries();
        byte[] name = text("Test radio");
        byte[] synthetic = text("test-only");
        byte[] mode = {2};
        byte[] config = packet(message(0x5703, join(param(1, name), param(2, synthetic), param(3, mode))));
        byte[] endpoint = param(2, ByteBuffer.allocate(4).putInt(53217).array());
        byte[] group = param(1, join(param(0, name), param(1, synthetic), param(2, new byte[]{36}),
                param(3, text("2001:db8::1")), param(3, text("192.0.2.10")), param(4, mode)));
        byte[] start = packet(message(0x4301, join(endpoint, group)));
        byte[] stream = join(config, start), original = stream.clone();
        int[] calls = new int[1];
        BluetoothHandoff.Target target = (ssid, password, host, port) -> {
            check(Arrays.equals(text(ssid), name) && Arrays.equals(text(password), synthetic));
            if ((calls[0]++ & 1) == 0) check(host == null && port == 0);
            else check("192.0.2.10".equals(host) && port == 53217);
        };
        for (int i = 0; i <= stream.length; ++i) {
            BluetoothHandoff handoff = new BluetoothHandoff(target);
            handoff.accept(Arrays.copyOfRange(stream, 0, i));
            handoff.accept(Arrays.copyOfRange(stream, i, stream.length));
            check(calls[0] == 2 * (i + 1));
        }
        check(Arrays.equals(original, stream));
        BluetoothHandoff handoff = new BluetoothHandoff(target);
        int before = calls[0];
        handoff.accept(packet(message(0x1234, message(0x4301, join(endpoint, group)))));
        handoff.accept(packet(message(0x4301, join(endpoint, group, new byte[]{0,3,0,1}))));
        handoff.accept(packet(message(0x4301, join(endpoint, endpoint, group))));
        handoff.accept(packet(message(0x4301, join(param(2, new byte[]{1,0,0,1}), group))));
        handoff.accept(packet(message(0x5703, join(param(1, name), param(2, synthetic), param(3, new byte[]{0})))));
        handoff.accept(packet(message(0x5703, join(param(1, text("a\0b")), param(2, synthetic), param(3, mode)))));
        byte[] bad = start.clone();
        bad[bad.length - 1] ^= 1;
        handoff.accept(bad);
        handoff.accept(packet(message(0x4301, new byte[4096])));
        check(calls[0] == before);
        for (byte b : stream) handoff.accept(new byte[]{b});
        check(calls[0] == before + 2);

        // 0x1d01 MessagesSentByAccessory (type 6): factory head units that advertise 0x5703
        // without 0x4301 trigger immediateFactory=true; head units advertising 0x4301 (or
        // without 0x1d01) keep immediateFactory=false so 0x4301 can still win.
        boolean[] lastImmediate = new boolean[1];
        int[] factoryCalls = new int[1];
        BluetoothHandoff.Target factoryTarget = new BluetoothHandoff.Target() {
            @Override public void handoff(String ssid, String password, String host, int port) {
                throw new AssertionError("expected 6-arg handoff");
            }
            @Override public void handoff(String ssid, String password, String host, int port, int security,
                    boolean immediateFactory) {
                check(host == null && port == 0 && security == 2);
                lastImmediate[0] = immediateFactory;
                ++factoryCalls[0];
            }
        };
        BluetoothHandoff noIdent = new BluetoothHandoff(factoryTarget);
        noIdent.accept(config);
        check(factoryCalls[0] == 1 && !lastImmediate[0]);

        byte[] identFactoryOnly = packet(message(0x1d01,
                param(6, new byte[]{0x57, 0x03, (byte) 0xae, 0x00})));
        BluetoothHandoff bmwStyle = new BluetoothHandoff(factoryTarget);
        bmwStyle.accept(identFactoryOnly);
        bmwStyle.accept(config);
        check(factoryCalls[0] == 2 && lastImmediate[0]);

        byte[] identWithDirect = packet(message(0x1d01,
                param(6, new byte[]{0x57, 0x03, 0x43, 0x01})));
        BluetoothHandoff dongleStyle = new BluetoothHandoff(factoryTarget);
        dongleStyle.accept(identWithDirect);
        dongleStyle.accept(config);
        check(factoryCalls[0] == 3 && !lastImmediate[0]);

        // Concatenated 0x1d01 + 0x5703 in a single iAP2 link packet triggers immediateFactory=true.
        byte[] concatPacket = packet(join(
                message(0x1d01, param(6, new byte[]{0x57, 0x03})),
                message(0x5703, join(param(1, name), param(2, synthetic), param(3, mode)))));
        BluetoothHandoff concat = new BluetoothHandoff(factoryTarget);
        concat.accept(concatPacket);
        check(factoryCalls[0] == 4 && lastImmediate[0]);

        // 0x5701 WiFiInformation: requires exactly one 1-byte zero RequestStatus; accepts WPA2/WPA3/omitted security.
        int[] wifiInfoCalls = new int[1];
        int[] wifiInfoSec = new int[1];
        BluetoothHandoff.Target wifiInfoTarget = new BluetoothHandoff.Target() {
            @Override public void handoff(String ssid, String password, String host, int port) {
                throw new AssertionError("expected 6-arg handoff");
            }
            @Override public void handoff(String ssid, String password, String host, int port, int security,
                    boolean immediateFactory) {
                check(host == null && port == 0);
                wifiInfoSec[0] = security;
                ++wifiInfoCalls[0];
            }
        };
        BluetoothHandoff wi = new BluetoothHandoff(wifiInfoTarget);
        // Valid 0x5701 with omitted security (defaults to WPA2) and explicit WPA3.
        wi.accept(packet(message(0x5701, join(param(0, new byte[]{0}),
                param(1, "OEM-AP".getBytes(StandardCharsets.UTF_8)),
                param(2, "secret12".getBytes(StandardCharsets.UTF_8))))));
        check(wifiInfoCalls[0] == 1 && wifiInfoSec[0] == 2);
        wi.accept(packet(message(0x5701, join(param(0, new byte[]{0}), param(1, name),
                param(2, synthetic), param(3, new byte[]{3})))));
        check(wifiInfoCalls[0] == 2 && wifiInfoSec[0] == 3);
        // Reject missing status, nonzero status, wrong status length, and duplicate status.
        wi.accept(packet(message(0x5701, join(param(1, name), param(2, synthetic), param(3, mode)))));
        wi.accept(packet(message(0x5701, join(param(0, new byte[]{1}), param(1, name), param(2, synthetic), param(3, mode)))));
        wi.accept(packet(message(0x5701, join(param(0, new byte[]{0, 0}), param(1, name), param(2, synthetic), param(3, mode)))));
        wi.accept(packet(message(0x5701, join(param(0, new byte[]{0}), param(0, new byte[]{0}), param(1, name), param(2, synthetic), param(3, mode)))));
        check(wifiInfoCalls[0] == 2);

        // Any 0x4301 (including IPv6-only or incomplete) cancels a deferred factory join,
        // whereas malformed link packets (bad checksum / oversize) or non-0x4301 messages do not.
        int[] cancelDeferredCalls = new int[1];
        int[] directCalls = new int[1];
        BluetoothHandoff.Target cancelTarget = new BluetoothHandoff.Target() {
            @Override public void handoff(String ssid, String password, String host, int port) {
                if (host != null && port > 0) ++directCalls[0];
            }
            @Override public void cancelDeferred() {
                ++cancelDeferredCalls[0];
            }
        };
        BluetoothHandoff ipv6Drop = new BluetoothHandoff(cancelTarget);
        ipv6Drop.accept(config);
        check(cancelDeferredCalls[0] == 0);
        // Bad checksum and unrelated control messages must not cancel a pending factory join.
        ipv6Drop.accept(bad);
        ipv6Drop.accept(packet(message(0x1234, message(0x4301, join(endpoint, group)))));
        ipv6Drop.accept(packet(message(0x4301, new byte[4096])));
        check(cancelDeferredCalls[0] == 0);
        // An IPv6-only 0x4301 cancels the deferred factory join without triggering handoff().
        ipv6Drop.accept(session("fe80::1", 53217));
        check(cancelDeferredCalls[0] == 1 && directCalls[0] == 0);
        // A portless or addressless 0x4301 also cancels any deferred factory join.
        ipv6Drop.accept(session(null, 53217));
        ipv6Drop.accept(session("192.0.2.10", 0));
        check(cancelDeferredCalls[0] == 3 && directCalls[0] == 0);
        // A later usable IPv4 0x4301 still succeeds on the same parser.
        ipv6Drop.accept(session("192.0.2.10", 53217));
        check(cancelDeferredCalls[0] == 4 && directCalls[0] == 1);

        // The Wi-Fi channel is optional: 0x4301 and 0x5703 can name one, and
        // anything but a single byte counts as none.
        int[] lastChannel = {-1};
        BluetoothHandoff channel = new BluetoothHandoff(new BluetoothHandoff.Target() {
            @Override public void handoff(String ssid, String password, String host, int port) {
                throw new AssertionError("expected 7-arg handoff");
            }
            @Override public void handoff(String ssid, String password, String host, int port, int security,
                    boolean immediateFactory, int named) {
                lastChannel[0] = named;
            }
        });
        channel.accept(start);
        check(lastChannel[0] == 36);
        channel.accept(session("192.0.2.10", 443));
        check(lastChannel[0] == 0);
        channel.accept(packet(message(0x5703, join(param(1, name), param(2, synthetic), param(3, mode),
                param(4, new byte[]{(byte) 149})))));
        check(lastChannel[0] == 149);
        channel.accept(packet(message(0x5703, join(param(1, name), param(2, synthetic), param(3, mode),
                param(4, new byte[]{0, 36})))));
        check(lastChannel[0] == 0);

        System.out.println("BluetoothHandoffTest: ok");
    }
}
