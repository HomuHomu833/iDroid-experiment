// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;

/**
 * Keep a single owner for shared preferences. The companion fetches the panel
 * choices on attach/resume, not on every resource lookup or frame. Both panels
 * save the watch appearance through the primary process.
 */
public final class WatchSettings extends ContentProvider {
    private static volatile Bundle panel = Bundle.EMPTY;

    private static Bundle request(Context c, String method, Bundle values) {
        Uri uri = Uri.parse("content://" + c.getPackageName() + ".watchsettings");
        return c.getContentResolver().call(uri, method, null, values);
    }

    static void refresh(Context c) {
        Bundle latest = request(c, "panel", null);
        if (latest != null) panel = latest;
    }

    static String string(Context c, String key, String fallback) {
        return WatchActivity.companion ? panel.getString(key, fallback)
                : c.getSharedPreferences("panel", Context.MODE_PRIVATE).getString(key, fallback);
    }

    static boolean flag(Context c, String key, boolean fallback) {
        return WatchActivity.companion ? panel.getBoolean(key, fallback)
                : c.getSharedPreferences("panel", Context.MODE_PRIVATE).getBoolean(key, fallback);
    }

    static int mode(Context c, String key, int fallback) {
        return WatchActivity.companion ? panel.getInt(key, fallback)
                : c.getSharedPreferences("panel", Context.MODE_PRIVATE).getInt(key, fallback);
    }

    static Bundle appearance(Context c, Bundle changes) {
        if (WatchActivity.companion) return request(c, "look", changes);
        SharedPreferences prefs = c.getSharedPreferences("watch-look", Context.MODE_PRIVATE);
        if (changes != null) {
            prefs.edit().putBoolean("band", changes.getBoolean("band"))
                    .putInt("colour", changes.getInt("colour"))
                    .putFloat("yaw", changes.getFloat("yaw"))
                    .putFloat("pitch", changes.getFloat("pitch")).apply();
            return Bundle.EMPTY;
        }
        Bundle result = new Bundle();
        result.putBoolean("band", prefs.getBoolean("band", true));
        result.putInt("colour", prefs.getInt("colour", 0));
        result.putFloat("yaw", prefs.getFloat("yaw", 0));
        result.putFloat("pitch", prefs.getFloat("pitch", 0));
        return result;
    }

    @Override public Bundle call(String method, String arg, Bundle values) {
        Context c = getContext();
        if ("look".equals(method)) return appearance(c, values);
        if (!"panel".equals(method)) throw new IllegalArgumentException(method);
        Bundle result = new Bundle();
        c.getSharedPreferences("panel", Context.MODE_PRIVATE).getAll().forEach((key, value) -> {
            if (value instanceof String) result.putString(key, (String) value);
            if (value instanceof Boolean) result.putBoolean(key, (Boolean) value);
            if (value instanceof Integer) result.putInt(key, (Integer) value);
        });
        return result;
    }

    @Override public boolean onCreate() { return true; }
    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sort) {
        throw new UnsupportedOperationException();
    }
    @Override public String getType(Uri uri) { return null; }
    @Override public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException(); }
    @Override public int delete(Uri uri, String where, String[] args) { throw new UnsupportedOperationException(); }
    @Override public int update(Uri uri, ContentValues values, String where, String[] args) {
        throw new UnsupportedOperationException();
    }
}
