// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.ClipData;
import android.content.Intent;
import android.net.Uri;

import java.util.ArrayList;
import java.util.LinkedHashSet;

/** File URIs shared with iDroid, whether they arrive in EXTRA_STREAM or only in ClipData. */
final class SharedFiles {
    private SharedFiles() { }

    static ArrayList<Uri> clipFiles(ClipData clip, boolean single) {
        ArrayList<Uri> out = new ArrayList<>();
        if (clip == null) return out;
        for (int i = 0; i < clip.getItemCount(); ++i) {
            Uri uri = clip.getItemAt(i).getUri();
            if (uri == null || !"content".equals(uri.getScheme()) || out.contains(uri)) continue;
            out.add(uri);
            if (single) break;
        }
        return out;
    }

    static ArrayList<Uri> files(Intent intent) {
        ArrayList<Uri> out = new ArrayList<>();
        String action = intent == null ? null : intent.getAction();
        if (Intent.ACTION_VIEW.equals(action) && intent.getData() != null) {
            out.add(intent.getData());
        } else if (Intent.ACTION_SEND.equals(action) || Intent.ACTION_SEND_MULTIPLE.equals(action)) {
            boolean single = Intent.ACTION_SEND.equals(action);
            // When streams are present the clip can also carry unrelated permission grants.
            // Only use the clip as the file list for senders that omit EXTRA_STREAM.
            if (!intent.hasExtra(Intent.EXTRA_STREAM)) return clipFiles(intent.getClipData(), single);
            if (single) {
                Object stream = intent.getParcelableExtra(Intent.EXTRA_STREAM);
                if (stream instanceof Uri) out.add((Uri) stream);
            } else {
                ArrayList<?> streams = intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
                // As with ClipData, each URI should create one job in first-seen order.
                LinkedHashSet<Uri> unique = new LinkedHashSet<>();
                if (streams != null) for (Object stream : streams)
                    if (stream instanceof Uri) unique.add((Uri) stream);
                out.addAll(unique);
            }
        }
        return out;
    }
}
