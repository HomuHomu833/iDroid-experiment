// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;
import org.json.JSONObject;

/** Run on Android with a writable scratch directory as the first argument. */
public final class CameraProfileTest {
    public static void main(String[] args) throws Exception {
        File root = Files.createTempDirectory(new File(args[0]).toPath(), "camera").toFile();
        File provider = new File(root, "System/Library/MediaCapture/ISP.mediacapture");
        File inventory = new File(root, "inventory.json");
        File tool = new File(root, "fwprep");
        try {
            JSONObject lenses = new JSONObject().put("Front Camera", new JSONObject().put("width", 1280)
                    .put("height", 720));
            ProcessBuilder on = GuestFiles.cameraCommand(tool, root, provider, inventory, lenses, true);
            if (!on.command().contains("-microphone")) throw new AssertionError("missing input");
            byte[] saved = Files.readAllBytes(inventory.toPath());
            if (GuestFiles.cameraCommand(tool, root, provider, inventory, null, false) != null)
                throw new AssertionError("installed a camera from stale inventory on first boot");
            if (!provider.getParentFile().mkdirs() || !provider.createNewFile()) throw new AssertionError();
            for (JSONObject failed : new JSONObject[]{null, new JSONObject()}) {
                ProcessBuilder off = GuestFiles.cameraCommand(tool, root, provider, inventory, failed, false);
                if (off == null || !off.command().equals(on.command().subList(0, 5))
                        || !Arrays.equals(saved, Files.readAllBytes(inventory.toPath())))
                    throw new AssertionError("lost cached lenses or retained input");
            }
        } finally {
            inventory.delete();
            provider.delete();
            for (File dir = provider.getParentFile(); !dir.equals(root); dir = dir.getParentFile()) dir.delete();
            root.delete();
        }
    }
}
