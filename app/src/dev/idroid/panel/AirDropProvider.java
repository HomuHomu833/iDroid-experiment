// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.List;
import java.util.Locale;

/**
 * What iOS's AirDrop shares, to Quick Share (GuestAirDrop): cache/airdrop/SHARE/FILE, read-only.
 * Not exported: the intent grants the files it names.
 */
public final class AirDropProvider extends ContentProvider {
    private static final String AUTHORITY = "dev.idroid.panel.airdrop";

    static File dir(Context c) {
        return new File(c.getCacheDir(), "airdrop");
    }

    static Uri uri(File f) {
        return new Uri.Builder().scheme("content").authority(AUTHORITY)
                .appendPath(f.getParentFile().getName()).appendPath(f.getName()).build();
    }

    static String mime(String name) {
        int dot = name.lastIndexOf('.');
        String type = dot < 0 ? null : MimeTypeMap.getSingleton()
                .getMimeTypeFromExtension(name.substring(dot + 1).toLowerCase(Locale.ROOT));
        return type != null ? type : "application/octet-stream";
    }

    private File file(Uri uri) throws FileNotFoundException {
        List<String> path = uri.getPathSegments();
        File f = dir(getContext());
        boolean good = path.size() == 2;
        for (String name : path) {
            good &= !name.contains("/") && !name.startsWith(".") && !name.isEmpty();
            f = new File(f, name);
        }
        if (!good || !f.isFile() || !inside(f)) throw new FileNotFoundException(String.valueOf(uri));
        return f;
    }

    /** iOS makes these files: a symbolic link in their place must not lead out of the directory. */
    private boolean inside(File f) {
        try {
            return f.getCanonicalPath().startsWith(dir(getContext()).getCanonicalPath() + File.separator);
        } catch (IOException e) {
            return false;
        }
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public String getType(Uri uri) {
        return mime(String.valueOf(uri.getLastPathSegment()));
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (!"r".equals(mode)) throw new SecurityException("read-only: " + uri);
        return ParcelFileDescriptor.open(file(uri), ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] args, String order) {
        File f;
        try {
            f = file(uri);
        } catch (FileNotFoundException e) {
            return null;
        }
        if (projection == null) projection = new String[] {OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        MatrixCursor c = new MatrixCursor(projection, 1);
        MatrixCursor.RowBuilder row = c.newRow();
        for (String col : projection) {
            row.add(OpenableColumns.DISPLAY_NAME.equals(col) ? f.getName()
                    : OpenableColumns.SIZE.equals(col) ? (Object) f.length() : null);
        }
        return c;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int delete(Uri uri, String selection, String[] args) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] args) {
        throw new UnsupportedOperationException();
    }
}
