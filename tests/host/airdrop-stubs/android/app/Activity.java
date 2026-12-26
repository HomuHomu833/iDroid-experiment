// SPDX-License-Identifier: GPL-3.0-or-later

package android.app;

import android.content.Intent;
import java.util.ArrayList;
import java.util.List;

public class Activity {
    public boolean finishing;
    public boolean destroyed;
    public RuntimeException quickShareActivityError;
    public RuntimeException quickShareError;
    public RuntimeException chooserError;
    public final List<Intent> started = new ArrayList<>();

    public boolean isFinishing() { return finishing; }
    public boolean isDestroyed() { return destroyed; }

    public void startActivity(Intent intent) {
        if (intent.isChooser()) {
            if (chooserError != null) throw chooserError;
        } else if (intent.getClassName() != null) {
            if (quickShareActivityError != null) throw quickShareActivityError;
        } else if (quickShareError != null) {
            throw quickShareError;
        }
        started.add(intent);
    }
}
