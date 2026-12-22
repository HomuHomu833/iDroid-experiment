// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;

/** A one-boot repair for persistent placeholders and icons shared by unrelated apps. */
final class IconCache {
    private IconCache() {}

    static final String REBUILD = "rebuild-icons-";
    static final String CACHE = "private/var/containers/Shared/SystemGroup/"
            + "systemgroup.com.apple.lsd.iconscache/Library/Caches/com.apple.IconsCache";

    // Leave requests pending for safe mode, diagnostics and CPU display boots.
    static boolean eligible(boolean ios, List<String> program, List<String> gpu, List<String> extra) {
        return ios && program.isEmpty() && !gpu.isEmpty() && unrestricted(gpu) && unrestricted(extra);
    }

    // A positional argument starts a custom program. Values can look like flags.
    private static boolean unrestricted(List<String> args) {
        for (int i = 0; i < args.size(); ) {
            String option = args.get(i);
            int width = BootStats.optionWidth(option);
            if (!option.startsWith("-") || i + width > args.size()) return false;
            if ("--gpu-only".equals(option)
                    || ("--gpu-not".equals(option) && "backboardd".equals(args.get(i + 1)))) return false;
            i += width;
        }
        return true;
    }

    // Called only before launchd. Keep the index and its bitmap store together.
    // Move them out of the guest in one operation before reclaiming any files.
    static File prepare(File home, List<String> command) throws IOException {
        Path base = home.toPath().toRealPath();
        Path cache = base.resolve("root").resolve(CACHE);
        File discarded = null;
        if (!Files.notExists(cache, LinkOption.NOFOLLOW_LINKS)) {
            if (!cache.equals(cache.toRealPath()) || !Files.isDirectory(cache, LinkOption.NOFOLLOW_LINKS))
                throw new IOException("Unexpected icon cache path");
            Path temp = Files.createTempDirectory(base, "icons-");
            try {
                Files.move(cache, temp.resolve("cache"));
            } catch (IOException e) {
                Files.deleteIfExists(temp);
                throw e;
            }
            discarded = temp.toFile();
        }
        // Even on a cold cache the GPU can produce the same bad entries. Only
        // the icon service draws on the CPU, and only for this repair boot.
        command.add("--gpu-not");
        command.add("iconservicesagent");
        return discarded;
    }
}
