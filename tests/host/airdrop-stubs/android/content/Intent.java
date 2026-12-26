// SPDX-License-Identifier: GPL-3.0-or-later

package android.content;

import android.net.Uri;
import java.util.ArrayList;

public class Intent {
    public static final String ACTION_SEND = "android.intent.action.SEND";
    public static final String ACTION_SEND_MULTIPLE = "android.intent.action.SEND_MULTIPLE";
    public static final String EXTRA_TEXT = "android.intent.extra.TEXT";
    public static final String EXTRA_STREAM = "android.intent.extra.STREAM";
    public static final int FLAG_GRANT_READ_URI_PERMISSION = 1;

    private final String action;
    private String pkg;
    private String className;
    private String type;
    private ClipData clip;
    private int flags;
    private String text;
    private Uri stream;
    private ArrayList<Uri> streams;
    private boolean chooser;

    public Intent(String action) { this.action = action; }

    public Intent(Intent other) {
        this.action = other.action;
        this.pkg = other.pkg;
        this.className = other.className;
        this.type = other.type;
        this.clip = other.clip;
        this.flags = other.flags;
        this.text = other.text;
        this.stream = other.stream;
        this.streams = other.streams == null ? null : new ArrayList<>(other.streams);
        this.chooser = other.chooser;
    }

    public Intent setPackage(String pkg) { this.pkg = pkg; return this; }
    public Intent setClassName(String pkg, String className) {
        this.pkg = pkg;
        this.className = className;
        return this;
    }
    public Intent setType(String type) { this.type = type; return this; }
    public Intent setClipData(ClipData clip) { this.clip = clip; return this; }
    public Intent addFlags(int flags) { this.flags |= flags; return this; }
    public Intent putExtra(String name, String value) {
        if (EXTRA_TEXT.equals(name)) this.text = value;
        return this;
    }
    public Intent putExtra(String name, Uri value) {
        if (EXTRA_STREAM.equals(name)) this.stream = value;
        return this;
    }
    public Intent putParcelableArrayListExtra(String name, ArrayList<Uri> value) {
        if (EXTRA_STREAM.equals(name)) this.streams = value == null ? null : new ArrayList<>(value);
        return this;
    }

    public String getAction() { return action; }
    public String getPackage() { return pkg; }
    public String getClassName() { return className; }
    public String getType() { return type; }
    public ClipData getClipData() { return clip; }
    public int getFlags() { return flags; }
    public String getStringExtra(String name) { return EXTRA_TEXT.equals(name) ? text : null; }
    public Uri getStream() { return stream; }
    public ArrayList<Uri> getStreams() { return streams; }
    public boolean isChooser() { return chooser; }

    public static Intent createChooser(Intent target, CharSequence title) {
        Intent c = new Intent(target);
        c.chooser = true;
        return c;
    }
}
