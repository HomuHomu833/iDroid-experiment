// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;

/** Verifies AudioLink.isVolumeTrackLost against real Android AudioTrack.setVolume return codes. */
public final class AudioVolumeReconnectTest {
    private static void check(boolean ok, String label) {
        if (!ok) throw new AssertionError("FAIL: " + label);
        System.out.println("ok: " + label);
    }

    public static void main(String[] args) {
        check(!AudioLink.isVolumeTrackLost(AudioTrack.SUCCESS), "SUCCESS is not lost");
        check(!AudioLink.isVolumeTrackLost(AudioTrack.ERROR_BAD_VALUE), "ERROR_BAD_VALUE is not lost");
        check(!AudioLink.isVolumeTrackLost(AudioTrack.ERROR), "ERROR is not lost");
        check(AudioLink.isVolumeTrackLost(AudioTrack.ERROR_INVALID_OPERATION),
                "ERROR_INVALID_OPERATION triggers reconnect");
        check(AudioLink.isVolumeTrackLost(AudioTrack.ERROR_DEAD_OBJECT),
                "ERROR_DEAD_OBJECT triggers reconnect");

        int rate = 48000;
        int minBytes = AudioTrack.getMinBufferSize(
                rate, AudioFormat.CHANNEL_OUT_STEREO, AudioFormat.ENCODING_PCM_16BIT);
        AudioTrack track = new AudioTrack.Builder()
                .setAudioAttributes(new AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
                .setAudioFormat(new AudioFormat.Builder()
                        .setSampleRate(rate)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO)
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT).build())
                .setBufferSizeInBytes(Math.max(minBytes, rate * 2 * 2 / 20))
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build();
        try {
            int liveRc = track.setVolume(0.5f);
            check(liveRc == AudioTrack.SUCCESS && !AudioLink.isVolumeTrackLost(liveRc),
                    "live AudioTrack.setVolume(0.5f) returns SUCCESS (" + liveRc + ")");
            int muteRc = track.setVolume(0f);
            check(muteRc == AudioTrack.SUCCESS && !AudioLink.isVolumeTrackLost(muteRc),
                    "live AudioTrack.setVolume(0f) returns SUCCESS (" + muteRc + ")");
        } finally {
            track.release();
        }
        int deadRc = track.setVolume(0.25f);
        check(AudioLink.isVolumeTrackLost(deadRc),
                "released AudioTrack.setVolume(0.25f) returns lost status (" + deadRc + ")");
        System.out.println("AudioVolumeReconnectTest passed");
    }
}
