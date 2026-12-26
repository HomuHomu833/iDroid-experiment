// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.app.Activity;

final class MainActivity extends Activity {
    static MainActivity current;
    boolean onScreen = true;

    static MainActivity shown() { return current; }

    boolean onScreen() { return onScreen; }
}
