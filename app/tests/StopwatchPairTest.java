// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import dev.idroid.panel.StopwatchPair.Sample;
import java.io.IOException;

public class StopwatchPairTest {
    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }

    public static void main(String[] args) throws IOException {
        Sample idle = new Sample(1, 0, 0), watch = new Sample(2, 0, 0);
        Sample started = new Sample(1, 2, 12345), paused = new Sample(1, 1, 2.75);
        StopwatchPair pair = new StopwatchPair();
        check(pair.observe(0, started) == null);
        check(pair.observe(1, watch) == null); // preserve preexisting state
        check(pair.observe(0, idle) == null);
        check(pair.observe(0, started) == null);
        check(pair.observe(0, paused) == null); // watch suspended
        check(pair.observe(1, watch) == paused);
        Sample peer = new Sample(2, 1, 2.750001);
        pair.confirm(1, paused, peer);
        check(pair.observe(1, peer) == null);
        check(pair.observe(1, watch) == null);
        check(pair.observe(0, paused) == watch);
        pair.confirm(0, watch, idle);
        check(pair.observe(0, idle) == null);
        check(pair.observe(0, started) == null);
        try {
            pair.observe(1, new Sample(2, 2, 12346));
            throw new AssertionError("overwrote concurrent start");
        } catch (IOException expected) { }
        try {
            pair.observe(0, new Sample(3, 0, 0));
            throw new AssertionError("accepted stale epoch");
        } catch (IOException expected) { }
        StopwatchPair laps = new StopwatchPair();
        Sample firstLap = new Sample(1, 2, 12345, 1.25);
        Sample secondLap = new Sample(2, 2, 12345, 1.25, 3.75);
        check(laps.observe(0, idle) == null);
        check(laps.observe(1, watch) == null);
        check(laps.observe(0, firstLap) == null);
        check(laps.observe(1, watch) == firstLap);
        laps.confirm(1, firstLap, new Sample(2, 2, 12345, 1.25));
        check(laps.observe(1, secondLap) == null);
        check(laps.observe(0, firstLap) == secondLap);
        try {
            laps.confirm(0, secondLap, new Sample(1, 2, 12345, 1.25, 3.7));
            throw new AssertionError("accepted incorrect split");
        } catch (IOException expected) { }
        // Either reader can report first. Never use just the first new
        // observation to decide which side to write.
        for (int changed = 0; changed < 2; changed++) {
            for (int first = 0; first < 2; first++) {
                StopwatchPair link = new StopwatchPair();
                Sample[] before = {idle, watch};
                Sample[] after = {new Sample(1, 1, 8.35, 3), new Sample(2, 1, 8.35, 3)};
                check(link.observe(0, idle) == null);
                check(link.observe(1, watch) == null);
                link.beginLink();
                check(link.observe(first, before[first]) == null);
                link.beginLink(); // disconnect again before both sides replied
                Sample[] live = before.clone();
                live[changed] = after[changed];
                check(link.observe(first, live[first]) == null);
                int other = 1 - first;
                check(link.observe(other, live[other]) == (other == changed ? null : after[changed]));
                int target = 1 - changed;
                check(link.observe(target, before[target]) == after[changed]);
                link.confirm(target, after[changed], after[target]);
                link.beginLink();
                check(link.observe(target, before[target]) == null); // reset offline
                check(link.observe(changed, after[changed]) == before[target]);
                // Lost reply after the peer applied the reset. Do not repeat it.
                link.unconfirmed();
                link.beginLink();
                check(link.observe(0, idle) == null);
                check(link.observe(1, watch) == null);
                check(link.observe(0, idle) == null);
            }
        }
        StopwatchPair reconnect = new StopwatchPair();
        reconnect.observe(0, idle);
        reconnect.observe(1, watch);
        reconnect.beginLink();
        check(reconnect.observe(1, peer) == null);
        check(reconnect.observe(0, started) == null); // independent edits
        check(reconnect.observe(1, watch) == null); // one returns to old value
        reconnect.beginLink();
        check(reconnect.observe(0, started) == null);
        check(reconnect.observe(1, watch) == null);
        check(reconnect.observe(0, idle) == null);
        reconnect.beginLink();
        check(reconnect.observe(0, started) == null);
        check(reconnect.observe(1, new Sample(3, 0, 0)) == null); // new process
        check(reconnect.observe(0, started) == null);
        StopwatchPair rejected = new StopwatchPair();
        rejected.observe(0, idle);
        rejected.observe(1, watch);
        rejected.observe(0, started);
        check(rejected.observe(1, watch) == started);
        rejected.unconfirmed();
        rejected.beginLink();
        check(rejected.observe(0, started) == null);
        check(rejected.observe(1, watch) == null); // no repeated writes
        Sample runningWatch = new Sample(2, 2, started.value);
        check(rejected.observe(1, runningWatch) == null);
        rejected.beginLink();
        Sample resumed = new Sample(1, 2, started.value + 5);
        check(rejected.observe(0, resumed) == null);
        check(rejected.observe(1, runningWatch) == resumed);
        System.out.println("StopwatchPairTest passed");
    }
}
