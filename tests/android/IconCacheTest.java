// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

public final class IconCacheTest {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError();
    }

    private static void rejected(Path home) throws Exception {
        List<String> cmd = new ArrayList<>();
        try {
            IconCache.prepare(home.toFile(), cmd);
            throw new AssertionError("unexpected cache accepted");
        } catch (IOException expected) {
            check(cmd.isEmpty());
        }
    }

    public static void main(String[] args) throws Exception {
        List<String> normal = Arrays.asList("--gpu", "socket", "--gpu-not", "cameracaptured");
        List<String> empty = new ArrayList<>();
        check(IconCache.eligible(true, empty, normal, empty));
        check(!IconCache.eligible(false, empty, normal, empty));
        check(!IconCache.eligible(true, Arrays.asList("/bin/test"), normal, empty));
        check(!IconCache.eligible(true, empty, empty, empty));
        check(!IconCache.eligible(true, empty, Arrays.asList("--gpu-only", "CollectionsPoster"), empty));
        check(!IconCache.eligible(true, empty, Arrays.asList("--gpu-not", "backboardd"), empty));

        check(!IconCache.eligible(true, empty, normal, Arrays.asList("--gpu-only", "CollectionsPoster")));
        check(!IconCache.eligible(true, empty, normal, Arrays.asList("--home-cores", "--gpu-not", "backboardd")));
        check(!IconCache.eligible(true, empty, normal, Arrays.asList("--gpu-not")));
        check(!IconCache.eligible(true, empty, normal, Arrays.asList("/bin/test")));
        check(IconCache.eligible(true, empty, normal, Arrays.asList("--only", "backboardd",
                "--serial", "--gpu-only", "--gpu-not", "cameracaptured")));
        check(IconCache.eligible(true, empty, normal, Arrays.asList("--mouse", "1", "--gpu-not",
                "backboardd", "4", "5", "6")));

        Path home = Files.createTempDirectory("icon-test").toRealPath();
        try {
            Path cache = home.resolve("root").resolve(IconCache.CACHE);
            Path pad = home.resolve("pad/root").resolve(IconCache.CACHE);
            Files.createDirectories(pad);
            Files.createDirectories(cache.resolve("store"));
            Path sibling = Files.createFile(cache.resolveSibling("other"));
            Files.createFile(cache.resolve("store/store-source-registry.map"));
            Files.createFile(cache.resolve("store/shared.isdata"));
            List<String> cmd = new ArrayList<>(Arrays.asList("--gpu-not", "cameracaptured"));
            File old = IconCache.prepare(home.toFile(), cmd);
            check(cmd.equals(Arrays.asList("--gpu-not", "cameracaptured", "--gpu-not", "iconservicesagent")));
            check(!Files.exists(cache) && Files.isDirectory(pad) && Files.exists(sibling));
            check(old.toPath().getParent().equals(home));
            check(Files.exists(old.toPath().resolve("cache/store/store-source-registry.map")));
            check(Files.exists(old.toPath().resolve("cache/store/shared.isdata")));

            cmd.clear();
            check(IconCache.prepare(home.toFile(), cmd) == null);
            check(cmd.equals(Arrays.asList("--gpu-not", "iconservicesagent")));
            Files.createFile(cache);
            rejected(home);
            Files.delete(cache);
            Files.createSymbolicLink(cache, pad);
            rejected(home);
            Files.delete(cache);
            Files.move(home.resolve("root"), home.resolve("saved"));
            Files.createSymbolicLink(home.resolve("root"), home.resolve("pad/root"));
            rejected(home);
            check(Files.isDirectory(pad));
        } finally {
            try (Stream<Path> files = Files.walk(home)) {
                for (Path p : files.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(p);
            }
        }
    }
}
