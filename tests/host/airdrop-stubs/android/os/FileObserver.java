// SPDX-License-Identifier: GPL-3.0-or-later

package android.os;

import java.util.ArrayList;
import java.util.List;

public abstract class FileObserver {
    public static final int MOVED_TO = 0x80;
    public static final int DELETE_SELF = 0x400;
    public static final int MOVE_SELF = 0x800;

    public static final List<FileObserver> CREATED = new ArrayList<>();

    public final String path;
    public final int mask;
    public boolean watching;
    public int starts;
    public int stops;

    public FileObserver(String path, int mask) {
        this.path = path;
        this.mask = mask;
        CREATED.add(this);
    }

    public void startWatching() {
        watching = true;
        starts++;
    }

    public void stopWatching() {
        watching = false;
        stops++;
    }

    public abstract void onEvent(int event, String path);
}
