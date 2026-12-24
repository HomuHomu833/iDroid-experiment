# Native stopwatch experiment

The normal full APK includes both adapters. The standard Mac guest build
(`scripts/build-installer.sh`) stages them for `scripts/build-apk.sh`.
Install both systems before booting iPhone. Restart iPhone if the watch was
installed later. A standalone watch does not load the adapter. Use test data
because this modifies the actual stopwatches. Safe mode, a custom
guest command or extra kernel options skip loading the adapter.

1. Open Clock → Stopwatch on iPhone and Stopwatch on the companion watch.
2. Start with both at zero. Existing unequal states stay separate until the
   two readings match. There is no Android setup page.
3. Start on the watch and tap Float. Stop on the phone. Read the two values
   after settling, then reset and start again from the phone. Expand the
   watch, stop there and check both readings. Test the Crown after sleep.
4. Take a lap on the watch and another on the phone. Pause and check the
   phone's lap table against the total, allowing for hundredth truncation.
   Resume without losing the previous laps and reset on the opposite device.

## Implementation and limits

The experiment targets iOS 27.2.1 (24B156) and watchOS 27.2 (24S118).
The guest model interfaces are firmware specific. iDroid's per-program
guest environment loads an adapter into each clock. Each one accesses only
its own native model on the main queue. A link lives in the Android watch
process while the companion is running. Each socket has its own reader, so a
sleeping watch cannot block sampling on the phone.

The two models number running and paused in opposite order. The adapters
exchange a normalized state and either a reference date in seconds adjusted
for prior intervals or a paused duration. Completed splits travel in order.
The phone stores offsets relative to the current lap. The watch records a
lap at an absolute date. Each screen refreshes independently.
A sender supplies the receiver's process epoch, prior state and value, plus
a short deadline. The receiver verifies them before changing its model and
returns a fresh sample. A read stalled for five seconds ends the link.
After reconnecting, both sides must send fresh samples. Only a single
change relative to the last agreement between the same two app processes
can propagate. Independent changes, an unconfirmed write or a process
restart require matching readings before sync resumes. Reset both if
necessary. No pending request or checkpoint is saved to disk. Sampling
can miss rapid intermediate transitions, including a reset followed by
new laps that differ from the other device’s saved history.

The private sockets do not authenticate guests sharing the same Android UID.
The clock relay does not use Apple pairing, WatchConnectivity or account sync. No claim is
made about restoring identical stopwatch histories after an app restart,
synchronizing more than 128 laps or running longer than a day.

Run the host checks from the repository root with
`javac -d build/test-pair app/src/dev/idroid/panel/StopwatchPair.java app/tests/StopwatchPairTest.java`
and `java -cp build/test-pair dev.idroid.panel.StopwatchPairTest`.

## Automatic window regression checks

Use an Android device with picture-in-picture permission and both systems
installed. Start from a stopped app, not a task switch.

1. With default settings, boot iPhone. Verify that no watch window opens.
2. In **Settings → Navigation and input**, enable **Open Apple Watch with
   iPhone**. Restart iPhone. Wait for the Home Screen and then the watch
   face in a floating window. The phone must still accept input.
3. Expand the watch and return with **iPhone**. Open the watch manually
   and tap **Float**. Close the window with × and switch apps. There should
   be no automatic reopening during this phone boot.
4. Start the app cold again. Check that the window returns once. Turn the
   setting off and repeat. Only the phone should start.
5. Check safe mode, screen pinning and a missing watch installation
   separately. None should start a second guest automatically. Removing
   either system clears the setting.

## Native countdown regression checks

Open Clock → Timers on iPhone and Timers on the watch. Leave both idle
for a second, then start a three-minute timer on the watch and tap Float.
Pause, resume and cancel on the phone, waiting for both views after each
tap. Repeat in reverse. Expand the floating watch and wake it before
tapping its controls. The views can differ by a displayed second. Let a
one-minute timer expire and dismiss the alerts independently.

Each session starts disarmed. Verify that an existing timer on connection,
concurrent starts, a second active timer or replacement by another UUID
leave independent timers alone. Return both apps to idle to try again.
Only the duration, running deadline and paused time are mirrored. Labels,
sounds and alert dismissal stay local. Each native app may keep recents.

Run the state tests with
`javac -d build/test-pair app/src/dev/idroid/panel/CountdownPair.java app/tests/CountdownPairTest.java`
and `java -cp build/test-pair dev.idroid.panel.CountdownPairTest`.

## Local time and alarm wake

1. Cold boot a phone and watch with Android set to a supported non-UTC
   time zone. Compare Clock with the floating watch face. Both should
   show Android local time. Restart both after a host time zone change.
2. On the watch, open Alarms, tap + and select minutes. Drag the Digital
   Crown to set a one-shot alarm two minutes ahead and tap the checkmark.
   Float the watch. Let its panel go dark while Android remains awake.
3. Verify the watch wakes with Snooze and Stop. Expand it, dismiss with
   Stop and let the display sleep again. Reopen Alarms and delete the
   test entry. Old alerts must not wake the watch again.
4. Repeat with a countdown to check that the two event lists can coexist.
   Test the parser with `cd tools/fwprep && ./with-apfs.sh test -run 'TestWatch(Alarm|Timer)' .`.

This wakes the visible guest panel only. It cannot wake Android or launch
a stopped guest. Do not rely on the guest as a wake-up alarm.

## Optional one-shot alarm sync

Use a disposable pair. Long-press iDroid → Settings → Navigation and input
→ Sync new Apple Watch alarms (off by default). Restart both guests. Open
Clock → Alarms and watch Alarms. Wait for both lists to load, then:

1. Add a one-time alarm on the watch and tap Float. Change the hour on
   iPhone, slide its switch off and enable it again on the watch. Check
   each change in both lists before proceeding. Delete it on iPhone.
2. Add another on iPhone. Expand the watch, select the alarm, scroll down
   and delete. Check that only the matching phone alarm disappeared.
3. Let a third alarm fire on both screens. Wait a few seconds, then stop it
   on iPhone within the first minute. Check both alerts disappear. Repeat
   with another alarm, this time stopping on the watch.
4. Snooze on the phone. The watch alert should remain. Stop it separately,
   then clean up both lists, including the snoozed alarm.

This revision requires a fresh opt-in because Stop can silence both
alerts. The relay must have seen both linked IDs firing at the same
instant in guest time. A switch turning off at fire time is insufficient.
It checks for a new dismissal timestamp within two seconds of the poll,
rechecks the source and asks the other guest to stop only the unchanged,
still-firing event. Very early stops can be missed. The model records
a dismissal, not the physical tap. Other system actions that produce
the same dismissal state in the first minute could propagate too.

The relay compares up to 32 rows per list in memory. It pairs new alarms
by native IDs after readback, never by matching time. It only copies the
time and enabled state. Changes to labels and sounds remain local. Sleep
and recurring alarms are excluded. A conflict, missed update, app exit or
disconnect can leave independent alarms that may still ring. Check both
lists before relying on an edit or deletion. Turning this off takes effect
on restart and leaves existing copies in place.

Run `javac -d build/test-pair app/src/dev/idroid/panel/AlarmPair.java app/tests/AlarmPairTest.java`
and `java -cp build/test-pair dev.idroid.panel.AlarmPairTest`.

## watchOS health service regression checks

Use a disposable watch installation. There is no need to import health
records or grant data access for this test.

1. Start with a watch prepared before the healthlited change. Boot with
   the updated fwprep. Check that the watch launchd cache contains
   com.apple.healthlited, with its Mach services and without RunAtLoad,
   KeepAlive or LaunchEvents. Check the old disabled override is absent.
2. Check process uptime across opening Activity and Workout. A first-use
   welcome screen is sufficient here. Look for timebase assertions and
   repeated restarts. Cold boot again and compare the launchd cache.
3. Run `cd tools/fwprep && ./with-apfs.sh test -run TestWatchHealthliteMigration .`.

The guest Mach timebase is 125/3 even where the host uses a different
counter frequency. This service check does not establish HealthKit
authorization, sensor input, exercise tracking or cross-device health sync.

## Watch accelerometer

Build the optional guest test on a Mac with the watchOS SDK.

```sh
mkdir -p build/guest
xcrun --sdk watchos clang -target arm64e-apple-watchos27.2 -fobjc-arc \
    -Wall -Wextra -Werror -framework Foundation -framework CoreMotion \
    tests/companion/watchmotion.m -o build/guest/watchmotion
codesign -f -s - build/guest/watchmotion
```

Use a disposable watch on a device with an accelerometer. Boot once with
the new registry before testing. With the guest stopped, stage the signed
binary under /usr/local/bin and use a temporary RunAtLoad launchd job
as mobile with stdout redirected to a test file. Follow the cache backup
and restore pattern in scripts/test-audio.sh, targeting the **watch** root.
Keep the panel attached and the phone still. The job waits 38 seconds for
startup, requests updates at 50 ms intervals for 20 seconds and checks
for finite, nonzero gravity readings with increasing timestamps. Expect
at least 100 valid samples, zero invalid samples and stopped=1. Remove the
test job, executable and output after the run.

Only raw acceleration is covered. Reported Core Motion availability alone
does not establish that any samples were delivered. Run the model checks
with `cd tools/fwprep && ./with-apfs.sh test -run TestMotionServicesByDevice .`.

## WatchConnectivity activation on iPhone and watchOS

Install both systems and cold boot iPhone. The Android launcher now adds
`-watch-companion` to `fwprep job` for this phone. That restores the
firmware's wcd Mach services on demand. A subsequent boot without the
watch installation drops the optional job again. The watch keeps its
existing native job independently.

### Matched app test

Use [SessionPair.swift](SessionPair.swift) as the sole SwiftUI app entry point
in both targets of an iOS app with a watchOS companion. Build in Swift 5
language mode. Embed the watch app in the phone app's Watch directory and
set the watch target's WKCompanionAppBundleIdentifier to the iOS bundle ID.
Use separate bundle IDs for the two executables. No health or notification
permissions are needed.

1. Install each target in its own disposable guest. On Pixel we used the
   iPhone IPA inbox and manually registered the watch target in a test
   watch image. Installing the phone app alone did not install the watch app.
2. Open both apps. Keep the watch awake. Record the activation callback,
   any error, the 15-second sample and the peer flags on each side. Repeat
   with the watch in PiP and a fresh launch of the iPhone app.
3. Tap Ping on each side. Offline means the app skipped sending because
   the session was inactive or unreachable. For a successful round trip,
   require Got ping on the receiver and Got pong on the sender. Check each
   direction separately.

On Pixel 10 Pro the iPhone reached state 2 with no error. Paired, Installed
and Reachable were all false. The watch stayed at state 0 at 15 seconds.
Both apps showed Offline. The watch's wcd accepted the test app connection
but failed to retrieve its application information and reported an empty
paired device list. The same lookup failed for NanoStopwatch. Manual
registration differs from deployment through a paired phone, so this
test does not isolate the cause of the missing application information.
The native clock relay uses separate local sockets.

### Optional HealthKit prompt check

For a second pass, add the HealthKit capability, a Health Share Usage
Description and the Swift compilation condition `HEALTH_STATUS` to both
targets. Leave the condition off for the connectivity-only test.
Use normal app and data containers on each device. The watch has no IPA
installer. In the isolated lab image we used the same container creation
and LaunchServices registration steps as the iPhone installer, then
verified the watch app was listed and could be removed from the app list.

The check asks HealthKit separately whether requesting read access to
step count, heart rate or workouts would need a prompt. It never calls
requestAuthorization, queries samples or saves records. "No prompt"
cannot establish read access. On Pixel both targets returned "needs
prompt" for all three types. The watch session still showed state 0 at
15 seconds with this installation method.
