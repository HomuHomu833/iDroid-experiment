// SPDX-License-Identifier: GPL-3.0-or-later

package android.content;

import android.content.res.Configuration;
import android.content.res.Resources;
import dev.idroid.panel.R;

import java.io.File;

public class Context {
    private final File cacheDir;
    private final Resources resources = new Resources();

    public Context(File cacheDir) {
        this.cacheDir = cacheDir;
    }

    public File getCacheDir() {
        return cacheDir;
    }

    public Context getApplicationContext() {
        return this;
    }

    public Resources getResources() {
        return resources;
    }

    public Context createConfigurationContext(Configuration config) {
        return this;
    }

    public String getString(int id) {
        switch (id) {
            case R.string.airdrop_looking: return "Looking for devices nearby…";
            case R.string.airdrop_not_opened: return "Quick Share could not be opened.";
            case R.string.airdrop_cannot_send: return "This content cannot be sent.";
            case R.string.airdrop_partial: return "Part of this cannot be sent. Nothing was sent.";
            default: return "";
        }
    }
}
