# SPDX-License-Identifier: GPL-3.0-or-later
"""Replay Android broadcasts and the 24B156 inquiry deadline without a radio."""

from pathlib import Path
import subprocess
import tempfile
import unittest


PANEL = Path(__file__).resolve().parents[2] / "app/src/dev/idroid/panel"

STUBS = {
    "android.Manifest": 'public static class permission { public static final String BLUETOOTH_PRIVILEGED = ""; }',
    "android.os.Build": "public static class VERSION { public static int SDK_INT = 37; }",
    "android.os.SystemClock": "public static long now; public static long elapsedRealtime() { return now; }",
    "android.content.Context": """
        public static final int RECEIVER_EXPORTED = 1;
        public static BroadcastReceiver listener;
        public <T> T getSystemService(Class<T> type) { return type.cast(new android.bluetooth.BluetoothManager()); }
        public void registerReceiver(BroadcastReceiver r, IntentFilter f, String p, Object h, int flags) { listener=r; }
        public void unregisterReceiver(BroadcastReceiver r) { listener=null; }
    """,
    "android.content.BroadcastReceiver": "public void onReceive(Context c, Intent i) {}",
    "android.content.Intent": """
        private final String action;
        private final java.util.Map<String, Object> extras = new java.util.HashMap<>();
        public Intent(String action) { this.action = action; }
        public String getAction() { return action; }
        public Intent putExtra(String name, Object value) { extras.put(name, value); return this; }
        public boolean hasExtra(String name) { return extras.containsKey(name); }
        @SuppressWarnings("unchecked")
        public <T> T getParcelableExtra(String name) { return (T) extras.get(name); }
        public String getStringExtra(String name) { return (String) extras.get(name); }
        public int getIntExtra(String name, int fallback) {
            return extras.get(name) instanceof Integer ? (Integer) extras.get(name) : fallback;
        }
        public short getShortExtra(String name, short fallback) {
            return extras.get(name) instanceof Short ? (Short) extras.get(name) : fallback;
        }
    """,
    "android.content.IntentFilter": "public IntentFilter(String action) {} public void addAction(String action) {}",
    "android.bluetooth.BluetoothManager": """
        public java.util.List<BluetoothDevice> getConnectedDevices(int p) { return java.util.Collections.emptyList(); }
    """,
    "android.bluetooth.BluetoothProfile": """
        public static final int A2DP=2, HEADSET=1, GATT=7, GATT_SERVER=8, STATE_CONNECTED=2, STATE_DISCONNECTED=0;
    """,
    "android.bluetooth.BluetoothAdapter": """
        public static final String ACTION_CONNECTION_STATE_CHANGED="changed", ACTION_DISCOVERY_FINISHED="finished",
            ACTION_STATE_CHANGED="state";
        public static int connected;
        public static long started, cancelled;
        public boolean isEnabled() { return true; }
        public int getProfileConnectionState(int profile) { return profile == connected ? 2 : 0; }
        public java.util.Set<BluetoothDevice> getBondedDevices() { return java.util.Collections.emptySet(); }
        public boolean isDiscovering() { return false; }
        public boolean startDiscovery() { started = android.os.SystemClock.now; return true; }
        public void cancelDiscovery() { cancelled = android.os.SystemClock.now; }
    """,
    "android.bluetooth.BluetoothDevice": """
        public static final int TRANSPORT_BREDR=1, TRANSPORT_LE=2, DEVICE_TYPE_UNKNOWN=0, DEVICE_TYPE_CLASSIC=1,
            DEVICE_TYPE_LE=2, DEVICE_TYPE_DUAL=3;
        public static final String ACTION_FOUND="found", ACTION_NAME_CHANGED="name", ACTION_CLASS_CHANGED="class",
            ACTION_ACL_CONNECTED="acl", EXTRA_DEVICE="device", EXTRA_DISCOVERY_RESULT_TYPE="type", EXTRA_RSSI="rssi",
            EXTRA_NAME="name", EXTRA_CLASS="class";
        private final String address;
        public BluetoothDevice() { this("01:02:03:04:05:06"); }
        public BluetoothDevice(String address) { this.address = address; }
        public boolean equals(Object o) {
            return o instanceof BluetoothDevice && address.equals(((BluetoothDevice)o).address);
        }
        public int hashCode() { return address.hashCode(); }
        public boolean isConnected(int transport) { return false; }
        public BluetoothClass cls = new BluetoothClass();
        public String name = "test";
        public BluetoothClass getBluetoothClass() { return cls; }
        public String getName() { return name; }
        public String getAddress() { return address; }
        public int getType() { return DEVICE_TYPE_CLASSIC; }
    """,
    "android.bluetooth.BluetoothClass": """
        public static class Device { public static class Major { public static final int AUDIO_VIDEO=1024; } }
        private final int cod;
        public BluetoothClass() { this(0x240418); }
        public BluetoothClass(int value) { cod = value; }
        public int getMajorDeviceClass() { return cod & 0x1f00; }
        public int getDeviceClass() { return cod & 0x1ffc; }
        public boolean hasService(int bit) { return (cod & bit) != 0; }
    """,
    "android.net.MacAddress": """
        public static MacAddress fromString(String value) { return new MacAddress(); }
        public byte[] toByteArray() { return new byte[]{1,2,3,4,5,6}; }
    """,
    "android.system.ErrnoException": "",
    "android.system.StructPollfd": "public java.io.FileDescriptor fd = new java.io.FileDescriptor();",
    "android.system.OsConstants": "public static final int SHUT_RDWR=2;",
    "android.util.Log": """
        public static String last;
        public static int i(String tag, String message) { last = message; return 0; }
    """,
    "android.system.Os": """
        public static boolean shortWrite, acl, ended;
        public static long written;
        public static final java.util.List<byte[]> packets = new java.util.ArrayList<>();
        public static final java.util.List<android.content.Intent> broadcasts = new java.util.ArrayList<>();
        public static int poll(StructPollfd[] fds, int timeout) throws ErrnoException {
            android.os.SystemClock.now += timeout;
            if (timeout > 0) {
                for (android.content.Intent i : broadcasts) android.content.Context.listener.onReceive(null, i);
                broadcasts.clear();
            }
            if (acl && android.os.SystemClock.now >= 2000) {
                acl = false;
                android.content.Context.listener.onReceive(null,
                        new android.content.Intent(android.bluetooth.BluetoothDevice.ACTION_ACL_CONNECTED));
            }
            return ended || android.os.SystemClock.now >= 5120 ? 1 : 0;
        }
        public static void shutdown(java.io.FileDescriptor fd, int how) throws ErrnoException { ended=true; }
        public static int write(java.io.FileDescriptor fd, byte[] b, int offset, int size)
                throws java.io.IOException, ErrnoException {
            written = android.os.SystemClock.now;
            if (!shortWrite) packets.add(java.util.Arrays.copyOfRange(b, offset, offset + size));
            return shortWrite ? size-1 : size;
        }
    """,
    "dev.idroid.panel.Kernel": "static boolean carPlayBluetooth() { return true; }",
    "dev.idroid.panel.BluetoothLink": """
        static android.bluetooth.BluetoothAdapter adapter(android.content.Context c) {
            return new android.bluetooth.BluetoothAdapter();
        }
    """,
    "dev.idroid.panel.BluetoothOutput": """
        static android.bluetooth.BluetoothDevice active(android.content.Context c, android.bluetooth.BluetoothAdapter a) {
            return new android.bluetooth.BluetoothDevice();
        }
    """,
    "dev.idroid.panel.BluetoothCarPlay": """
        static class Candidate {
            byte[] record = new byte[14];
            boolean sent;
            void reported() { sent=true; }
        }
    """,
    "dev.idroid.panel.BluetoothPairing": """
        BluetoothDiscovery.AudioPeers<android.bluetooth.BluetoothDevice> audio = new BluetoothDiscovery.AudioPeers<>();
        BluetoothCarPlay.Candidate candidate;
        BluetoothCarPlay.Candidate carCandidate() { return android.os.SystemClock.now >= 3100 ? candidate : null; }
    """,
}

DRIVER = """package dev.idroid.panel;
import android.bluetooth.*;
import static android.bluetooth.BluetoothDevice.*;
import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;
import android.system.*;

public class InquiryReplay {
    private static void check(boolean ok) { if (!ok) throw new AssertionError(); }
    private static void results(BluetoothDevice device, Integer expectedRssi, Intent... events) throws Exception {
        SystemClock.now = 350;
        BluetoothAdapter.connected = 0;
        Os.shortWrite = Os.ended = Os.acl = false;
        Os.packets.clear();
        java.util.Collections.addAll(Os.broadcasts, events);
        BluetoothPairing pairing = new BluetoothPairing();
        BluetoothInquiry.scan(new Context(), new StructPollfd[]{new StructPollfd()}, new BluetoothDiscovery(), pairing, 0);
        check(Context.listener == null && Os.broadcasts.isEmpty());
        check(Os.packets.size() == (expectedRssi == null ? 0 : 1));
        if (expectedRssi != null) {
            byte[] packet = Os.packets.get(0);
            check(packet[6] == 0x18 && packet[7] == 0x04 && packet[8] == 0x24);
            check(packet[9] == expectedRssi);
            check("Headset".equals(new String(packet, 10, packet.length - 10, java.nio.charset.StandardCharsets.UTF_8)));
        }
        byte[] request = {'C',1,2,3,4,5,6};
        check(pairing.audio.take(request, SystemClock.now) == null);
        pairing.audio.input(SystemClock.now + 1);
        BluetoothDevice selected = pairing.audio.take(request, SystemClock.now + 2);
        check(expectedRssi == null ? selected == null : device.equals(selected));
    }
    private static void sightings() throws Exception {
        BluetoothDevice device = new BluetoothDevice();
        device.name = null;
        device.cls = null;
        Intent found = new Intent(ACTION_FOUND).putExtra(EXTRA_DEVICE, device)
                .putExtra(EXTRA_CLASS, new BluetoothClass()).putExtra(EXTRA_NAME, "Headset");
        // Android can deliver a different BluetoothDevice object for the same address.
        BluetoothDevice update = new BluetoothDevice(device.getAddress());
        update.cls = null;
        Intent named = new Intent(ACTION_NAME_CHANGED).putExtra(EXTRA_DEVICE, update).putExtra(EXTRA_NAME, "Headset");
        results(device, 0, found, found, named); // optional RSSI, repeated sightings
        check("Classic discovery: found=2 classic=2 missingRssi=2 forwarded=1".equals(android.util.Log.last));
        results(device, null, named); // a late name alone cannot create a sighting in another scan
        Intent measured = new Intent(ACTION_FOUND).putExtra(EXTRA_DEVICE, device)
                .putExtra(EXTRA_CLASS, new BluetoothClass()).putExtra(EXTRA_RSSI, (short)-74);
        results(device, -74, measured, named); // no class in the name update or the getter
        update.cls = new BluetoothClass(0);
        results(device, -74, measured, named); // an empty getter must not replace the broadcast class
        Intent unresolved = new Intent(ACTION_FOUND).putExtra(EXTRA_DEVICE, device)
                .putExtra(EXTRA_CLASS, new BluetoothClass(0)).putExtra(EXTRA_RSSI, (short)-66);
        update.cls = new BluetoothClass();
        results(device, -66, unresolved, named); // a later getter can resolve an initially empty class
        update.cls = null;
        results(device, -66, measured, unresolved, named); // a zero broadcast must not erase a known class
        results(device, -74, measured, found); // missing RSSI must not erase a measurement
        results(device, -57, found.putExtra(EXTRA_RSSI, (short)-57));
        results(device, null, found.putExtra(EXTRA_RSSI, (short)127), named);
        results(device, null, found.putExtra(EXTRA_RSSI, (short)-128), named);
        results(device, null, found.putExtra(EXTRA_RSSI, "bad"), named);
        Intent unnamed = new Intent(ACTION_FOUND).putExtra(EXTRA_DEVICE, device)
                .putExtra(EXTRA_CLASS, new BluetoothClass());
        results(device, 0, unnamed, named);
        results(device, null, unnamed, new Intent(ACTION_NAME_CHANGED)
                .putExtra(EXTRA_DEVICE, new BluetoothDevice("01:02:03:04:05:07")).putExtra(EXTRA_NAME, "Headset"));
        results(device, -61, unnamed, found.putExtra(EXTRA_RSSI, (short)-61));
        results(device, null, unnamed.putExtra(EXTRA_DISCOVERY_RESULT_TYPE, DEVICE_TYPE_LE), named);
    }
    private static void scan(int profile, boolean car, boolean shortWrite) throws Exception {
        SystemClock.now = 350; // BluetoothLink's debounce
        BluetoothAdapter.connected = profile;
        BluetoothAdapter.started = BluetoothAdapter.cancelled = Os.written = -1;
        Os.shortWrite = shortWrite;
        Os.ended = false;
        Os.acl = car && profile == 0;
        BluetoothPairing pairing = new BluetoothPairing();
        if (car) pairing.candidate = new BluetoothCarPlay.Candidate();
        BluetoothInquiry.scan(new Context(), new StructPollfd[]{new StructPollfd()}, new BluetoothDiscovery(), pairing, 0);
        check(Context.listener == null);
        check(BluetoothAdapter.started == (profile == 0 ? 350 : -1));
        if (car) {
            check(Os.written >= 3100 && Os.written < 5120);
            check(pairing.candidate.sent != shortWrite);
            if (profile == 0) check(BluetoothAdapter.cancelled < 3100);
        } else if (profile == BluetoothProfile.A2DP) {
            check(Os.written == 350 + 1280);
        } else {
            check(Os.written == -1 && BluetoothAdapter.cancelled >= 5120);
        }
    }
    public static void main(String[] args) throws Exception {
        scan(0, false, false);
        scan(BluetoothProfile.A2DP, false, false);
        android.os.Build.VERSION.SDK_INT = 31;
        sightings();
        android.os.Build.VERSION.SDK_INT = 36;
        sightings();
        scan(0, true, false);
        scan(BluetoothProfile.HEADSET, true, false);
        scan(BluetoothProfile.HEADSET, true, true);
    }
}
"""


class BluetoothInquiryTest(unittest.TestCase):
    def test_sightings_and_guest_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for qualified, body in STUBS.items():
                package, name = qualified.rsplit(".", 1)
                base = " extends Exception" if name == "ErrnoException" else ""
                (folder / (name + ".java")).write_text(f"package {package}; public class {name}{base} {{{body}}}\n")
            (folder / "InquiryReplay.java").write_text(DRIVER)
            sources = [PANEL / "BluetoothDiscovery.java", PANEL / "BluetoothInquiry.java"]
            subprocess.run(["javac", "--release", "8", "-Xlint:-options", "-d", tmp,
                            *folder.glob("*.java"), *sources], check=True)
            subprocess.run(["java", "-cp", tmp, "dev.idroid.panel.InquiryReplay"], check=True, timeout=15)
