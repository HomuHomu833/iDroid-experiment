// SPDX-License-Identifier: GPL-3.0-or-later

package android.content;

import android.net.Uri;
import java.util.ArrayList;
import java.util.List;

public class ClipData {
    public static final class Item {
        public final Uri uri;
        public Item(Uri uri) { this.uri = uri; }
    }

    private final List<Item> items = new ArrayList<>();

    public static ClipData newRawUri(CharSequence label, Uri uri) {
        ClipData c = new ClipData();
        c.items.add(new Item(uri));
        return c;
    }

    public void addItem(Item item) {
        items.add(item);
    }

    public int getItemCount() {
        return items.size();
    }
}
