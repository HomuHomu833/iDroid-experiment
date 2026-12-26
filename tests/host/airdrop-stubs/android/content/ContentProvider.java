// SPDX-License-Identifier: GPL-3.0-or-later

package android.content;

import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import java.io.FileNotFoundException;

public abstract class ContentProvider {
    private Context context;

    public void attachInfo(Context c) {
        context = c;
        onCreate();
    }

    public final Context getContext() {
        return context;
    }

    public abstract boolean onCreate();
    public abstract String getType(Uri uri);
    public abstract ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException;
    public abstract Cursor query(Uri uri, String[] projection, String selection, String[] args, String order);
    public abstract Uri insert(Uri uri, ContentValues values);
    public abstract int delete(Uri uri, String selection, String[] args);
    public abstract int update(Uri uri, ContentValues values, String selection, String[] args);
}
