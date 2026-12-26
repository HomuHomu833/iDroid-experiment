// SPDX-License-Identifier: GPL-3.0-or-later

package android.os;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;

public class ParcelFileDescriptor implements AutoCloseable {
    public static final int MODE_READ_ONLY = 0x10000000;
    private final File file;
    private final InputStream stream;

    private ParcelFileDescriptor(File file) throws FileNotFoundException {
        this.file = file;
        this.stream = new FileInputStream(file);
    }

    public static ParcelFileDescriptor open(File file, int mode) throws FileNotFoundException {
        if (mode != MODE_READ_ONLY) throw new IllegalArgumentException("unsupported mode: " + mode);
        return new ParcelFileDescriptor(file);
    }

    public File getFile() {
        return file;
    }

    public InputStream getStream() {
        return stream;
    }

    @Override
    public void close() throws IOException {
        stream.close();
    }
}
