// SPDX-License-Identifier: GPL-3.0-or-later

package android.content.res;

import android.os.LocaleList;

public class Configuration {
    public LocaleList locales;

    public Configuration() {}

    public Configuration(Configuration other) {
        this.locales = other == null ? null : other.locales;
    }

    public void setLocales(LocaleList locales) {
        this.locales = locales;
    }
}
