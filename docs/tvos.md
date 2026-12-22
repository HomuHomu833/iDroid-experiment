<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Apple TV 4K on Android (experimental)

iDroid can run **AppleTV14,1 (J255AP), tvOS 27.3 build 24K312**.
After a one-time import, select Apple TV 4K like any installed device and use
the Android screen as a remote. The APK runs the guest and displays it locally.
You can disconnect the computer after import. The separate `files/tv/` home
keeps the phone, tablet, Mac and watch guests intact.

Apple distributes this build as an OTA instead of an IPSW. It needs a Mac for
LZRaven decompression. The Android firmware downloader cannot handle it.
The Apple TV entry appears only when a prepared root is present.

## Requirements

- Use a debuggable APK from this revision with fwprep, gpu-host and the Watch
  Metal bundle. The standard APK build supplies these. You can also follow
  [Building](building.md) to build your own APK with the same signing key.
- On macOS 27 install Xcode command line tools, Go, Python 3 and adb.
  Use a device that can run the [GPU host](../gpu/README.md) with its stock
  Vulkan driver. This path requires the GPU and the usual Android child process
  limit adjustment. Keep the device awake and USB debugging connected.
- Allow 22 GiB free on Android during installation and about 32 GiB on the Mac
  for the OTA, extracted files and temporary archive, in addition to the build.
- Start with a fresh, trusted System volume and matching device tree. Keep both
  outside version control. A prepared shared cache cannot be prepared twice.

### Preparing the inputs

One way to extract a full OTA is [CarrySeed's host fwprep](https://github.com/everettjf/carryseed/tree/4ad341dae89db57b74d53ae87a2e8c8661dbc287/tools/fwprep).
Its OTA reader uses LZRaven from macOS 27. Use the AppleTV14,1 full OTA listed in
[its device table](https://github.com/everettjf/carryseed/blob/4ad341dae89db57b74d53ae87a2e8c8661dbc287/tools/fwprep/devices.json)
and the matching CarrySeed checkout. Run these commands from the iDroid checkout
with `CARRYSEED` set to that checkout's absolute path and `OTA` to your local OTA.

```sh
mkdir -p work/tvos
"$CARRYSEED/tools/fwprep/with-apfs.sh" build -o "$PWD/work/tvos/extract" .
work/tvos/extract ota "$OTA" work/tvos/system DeviceTree.j255ap.im4p
```

### Importing

```sh
adb devices
export ANDROID_SERIAL=...  # select the target phone
scripts/tvos.sh work/tvos/system work/tvos/DeviceTree.j255ap.im4p
```

Uninstalling iDroid deletes all guests. To update an existing installation,
use the same signing key. The importer checks the device tree with the APK’s
fwprep and uses Xcode’s vtool to retarget iDroid’s own Watch graphics client
for tvOS. Only the imported guest stores that copy. If a future APK changes
the GPU protocol, this experimental guest may need a fresh import.
The script expands hard links into separate files, stages a compressed archive on
the device, then runs the APK's own fwprep in its private directory. Allow several
minutes. It refuses to overwrite an installed TV. If an interrupted import leaves
a staging tree, clear just that tree with
`adb shell run-as dev.idroid.panel rm -rf files/tv/import` once the import has stopped.

### Using the remote

If the welcome screen was open during import, fully close iDroid first.
Open iDroid and choose **Apple TV 4K** on the welcome screen. With another
guest already active, long-press iDroid's launcher icon and choose
**Settings → Device → Apple TV 4K**.

The first boot can take a minute. The TV is landscape.
The whole screen acts as a clickpad, including the area beside the picture.

| Action | Touch | Keyboard or D-pad |
| --- | --- | --- |
| Move focus | Swipe once in the direction of travel | Arrow |
| Select | Tap anywhere | Enter or center |
| Back | Android Back | Escape |
| TV button (Home by default) | Hold, then release | Home |
| Play/Pause | | Space or media Play/Pause |

For small text, spread two fingers to magnify the entire TV picture up to 4×.
Drag with both fingers to pan the enlarged picture. Pinch inward to fit and
recenter it. The picture moves only along edges that extend beyond the phone.
Lift both fingers before using the one-finger remote again. Zooming changes
only the view on Android, so the guest keeps its resolution and focus.

Use the normal device switcher to return to another guest. Delete the TV from
Settings like any installed system.

### Limits

Use hardware rendering. Apple Account services, app installation, protected video,
Siri, HDMI mode switching and guest audio are outside this experiment.
