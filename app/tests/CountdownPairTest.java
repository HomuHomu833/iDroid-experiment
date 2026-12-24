// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import dev.idroid.panel.CountdownPair.Reading;
import static dev.idroid.panel.CountdownPair.*;

public class CountdownPairTest {
    private static final Reading EMPTY_ROW = new Reading(EMPTY, 0, 0, 0, 0);
    private static final Reading PHONE = new Reading(RUNNING, 1, 1, 150, 60);
    private static final Reading WATCH = new Reading(RUNNING, 2, 2, 150.05, 60);
    private static final Reading BUSY_ROW = new Reading(BUSY, 0, 0, 0, 0);

    private static void check(boolean value) {
        if (!value) throw new AssertionError();
    }

    private static CountdownPair linked() {
        CountdownPair pair = new CountdownPair();
        check(pair.target(EMPTY_ROW, EMPTY_ROW, 100) == -1);
        check(pair.target(PHONE, EMPTY_ROW, 100) == 1);
        check(pair.confirm(PHONE, EMPTY_ROW, WATCH, 1));
        return pair;
    }

    public static void main(String[] args) {
        CountdownPair pair = new CountdownPair();
        check(pair.target(PHONE, EMPTY_ROW, 100) == -1);
        check(pair.target(EMPTY_ROW, WATCH, 100) == -1);
        check(pair.target(EMPTY_ROW, EMPTY_ROW, 100) == -1);
        check(pair.target(EMPTY_ROW, WATCH, 100) == 0);
        check(pair.confirm(WATCH, EMPTY_ROW, PHONE, 0));
        check(pair.target(PHONE, WATCH, 105) == -1);
        Reading paused = new Reading(PAUSED, 2, 2, 42, 60);
        Reading peer = new Reading(PAUSED, 1, 1, 42, 60);
        check(pair.target(PHONE, paused, 108) == 0);
        check(pair.confirm(paused, PHONE, peer, 0));
        check(pair.target(PHONE, paused, 108) == 1);
        check(pair.confirm(PHONE, paused, WATCH, 1));
        check(pair.target(EMPTY_ROW, WATCH, 110) == 1);
        check(pair.confirm(EMPTY_ROW, WATCH, EMPTY_ROW, 1));
        check(pair.target(PHONE, WATCH, 111) == -1); // simultaneous starts
        check(pair.target(PHONE, EMPTY_ROW, 112) == -1);
        check(linked().target(PHONE, EMPTY_ROW, 110) == 0);
        check(linked().target(EMPTY_ROW, WATCH, 149.9) == -1);
        check(linked().target(EMPTY_ROW, BUSY_ROW, 110) == -1);
        check(linked().target(PHONE, new Reading(PAUSED, 3, 2, 42, 60), 110) == -1);
        check(linked().target(PHONE, new Reading(RUNNING, 2, 2, 160, 60), 110) == -1);
        check(linked().target(peer, new Reading(PAUSED, 2, 2, 32, 60), 110) == -1);
        check(!new Reading(PAUSED, 1, 1, Double.NaN, 60).usable(110));
        check(!new Reading(RUNNING, 1, 1, 170, 25).usable(110));
        pair = linked();
        check(pair.target(peer, WATCH, 110) == 1);
        check(!pair.confirm(peer, WATCH, BUSY_ROW, 1));
        check(pair.target(peer, WATCH, 111) == -1); // never retry an uncertain write
        System.out.println("CountdownPairTest passed");
    }
}
