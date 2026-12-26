// SPDX-License-Identifier: GPL-3.0-or-later

package android.database;

public interface Cursor {
    int getCount();
    boolean moveToFirst();
    int getColumnIndex(String name);
    String getString(int column);
    long getLong(int column);
    boolean isNull(int column);
    void close();
}
