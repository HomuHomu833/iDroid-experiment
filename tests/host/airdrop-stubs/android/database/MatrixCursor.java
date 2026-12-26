// SPDX-License-Identifier: GPL-3.0-or-later

package android.database;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class MatrixCursor implements Cursor {
    private final String[] columns;
    private final List<Object[]> rows = new ArrayList<>();
    private int pos = -1;

    public MatrixCursor(String[] columns, int initialCapacity) {
        this.columns = columns;
    }

    public RowBuilder newRow() {
        Object[] row = new Object[columns.length];
        rows.add(row);
        return new RowBuilder(row);
    }

    public final class RowBuilder {
        private final Object[] row;
        private int idx;

        RowBuilder(Object[] row) {
            this.row = row;
        }

        public RowBuilder add(Object v) {
            row[idx++] = v;
            return this;
        }
    }

    @Override
    public int getCount() {
        return rows.size();
    }

    @Override
    public boolean moveToFirst() {
        if (rows.isEmpty()) return false;
        pos = 0;
        return true;
    }

    @Override
    public int getColumnIndex(String name) {
        return Arrays.asList(columns).indexOf(name);
    }

    @Override
    public String getString(int column) {
        Object v = rows.get(pos)[column];
        return v == null ? null : String.valueOf(v);
    }

    @Override
    public long getLong(int column) {
        Object v = rows.get(pos)[column];
        return v == null ? 0L : ((Number) v).longValue();
    }

    @Override
    public boolean isNull(int column) {
        return rows.get(pos)[column] == null;
    }

    @Override
    public void close() {}
}
