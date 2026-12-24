// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import dev.idroid.panel.AlarmPair.Change;
import dev.idroid.panel.AlarmPair.Row;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

public class AlarmPairTest {
    private static final Row PHONE = row(1, 421), WATCH = row(2, 421);

    private static Row row(int id, long value) {
        return new Row(new UUID(0, id), value, 1);
    }

    private static Map<UUID, Row> list(Row... rows) {
        Map<UUID, Row> map = new HashMap<>();
        for (Row r : rows) map.put(r.id, r);
        return map;
    }

    private static void check(boolean value) {
        if (!value) throw new AssertionError();
    }

    private static AlarmPair linked() {
        AlarmPair pair = new AlarmPair();
        check(pair.next(list(), list(), 100) == null);
        Change add = pair.next(list(PHONE), list(), 100);
        check(add.toWatch && add.op == AlarmPair.ADD && pair.confirm(add, list(WATCH)));
        check(pair.next(list(PHONE), list(WATCH), 100) == null);
        return pair;
    }

    public static void main(String[] args) {
        AlarmPair pair = linked();
        Row p = row(1, -421), w = row(2, -421);
        Change edit = pair.next(list(PHONE), list(w), 100);
        check(!edit.toWatch && edit.op == AlarmPair.EDIT && pair.confirm(edit, list(p)));
        edit = pair.next(list(row(1, 480)), list(w), 100);
        check(edit.toWatch && pair.confirm(edit, list(row(2, 480))));
        Change remove = pair.next(list(), list(row(2, 480)), 100);
        check(remove.op == AlarmPair.REMOVE && pair.confirm(remove, list()));
        Change add = pair.next(list(), list(WATCH), 100);
        check(!add.toWatch && pair.confirm(add, list(PHONE)));
        remove = pair.next(list(PHONE), list(), 100);
        check(!remove.toWatch && pair.confirm(remove, list()));

        pair = new AlarmPair();
        check(pair.next(list(PHONE), list(WATCH), 100) == null);
        check(pair.next(list(p), list(WATCH), 100) == null); // pre-existing
        check(pair.next(list(p), list(), 100) == null);
        check(pair.next(list(p), list(WATCH), 100) == null); // same minute
        check(pair.next(list(p), list(WATCH, row(3, 0)), 100) == null);
        pair = linked();
        check(pair.next(list(p), list(row(2, 123)), 100) == null); // conflict
        check(pair.next(list(), list(row(2, 123)), 100) == null);
        pair = linked();
        check(pair.next(list(row(1, 0)), list(WATCH), 100) == null); // fired or excluded
        check(pair.next(list(), list(WATCH), 100) == null);
        check(linked().next(list(row(3, 421)), list(WATCH), 100) == null);
        pair = linked();
        edit = pair.next(list(p), list(WATCH), 100);
        check(!pair.confirm(edit, list(row(4, -421))));
        check(!pair.confirm(edit, list(WATCH)));
        check(!pair.confirm(edit, list(w, row(4, 120))));
        pair = linked();
        Row p2 = row(3, 580), w2 = row(4, 580);
        add = pair.next(list(PHONE, p2), list(WATCH), 100);
        check(pair.confirm(add, list(WATCH, w2)));
        remove = pair.next(list(PHONE, p2), list(w2), 100);
        check(remove.before.id.equals(PHONE.id) && pair.confirm(remove, list(p2)));
        edit = pair.next(list(row(3, -580)), list(w2), 100);
        check(edit.before.id.equals(w2.id) && pair.confirm(edit, list(row(4, -580))));
        pair = new AlarmPair(); // reconnect discards both mappings
        check(pair.next(list(PHONE, p2), list(WATCH, w2), 100) == null);
        check(pair.next(list(PHONE), list(WATCH, w2), 100) == null);
        check(pair.next(list(), list(WATCH, w2), 100) == null);
        Row rp = new Row(PHONE.id, 0, 100, 100, 0);
        Row rw = new Row(WATCH.id, 0, 100, 100, 0);
        Row dp = new Row(PHONE.id, 0, 118, 100, 118);
        Row dw = new Row(WATCH.id, 0, 119, 100, 119);
        pair = linked();
        check(pair.next(list(rp), list(rw), 100) == null);
        Change stop = pair.next(list(dp), list(rw), 119);
        check(stop.op == AlarmPair.DISMISS && stop.toWatch && stop.before == rw);
        check(!pair.confirm(stop, list(rw)) && !pair.confirm(stop, list()));
        check(pair.confirm(stop, list(dw)));
        check(pair.next(list(dp), list(), 120) == null);

        pair = linked();
        check(pair.next(list(PHONE), list(rw), 100) == null);
        check(pair.next(list(rp), list(rw), 101) == null);
        stop = pair.next(list(rp), list(dw), 119);
        check(stop.op == AlarmPair.DISMISS && !stop.toWatch && stop.before == rp);
        check(pair.confirm(stop, list(new Row(PHONE.id, 0, 120, 100, 120))));

        // No peer action on snooze, disappearance, missed fire, late or stale dismissal.
        for (Row ignored : new Row[] {row(1, 0), row(1, -421), PHONE,
                new Row(PHONE.id, 0, 119, 101, 119),
                new Row(PHONE.id, 0, 120, 100, 120)}) {
            pair = linked();
            pair.next(list(rp), list(rw), 100);
            check(pair.next(list(ignored), list(rw), 119) == null);
        }
        for (double late : new double[] {121, 160}) {
            pair = linked();
            pair.next(list(rp), list(rw), 100);
            check(pair.next(list(new Row(PHONE.id, 0, late, 100, late == 121 ? 118 : late)),
                    list(rw), late) == null);
        }
        pair = linked();
        check(pair.next(list(rp), list(WATCH), 100) == null);
        check(pair.next(list(dp), list(WATCH), 118) == null);
        pair = new AlarmPair();
        pair.next(list(rp), list(rw), 100);
        check(pair.next(list(dp), list(rw), 119) == null);
        pair = linked();
        pair.next(list(rp), list(rw), 100);
        check(pair.next(list(), list(rw), 118) == null);
        pair = linked();
        pair.next(list(rp), list(rw), 100);
        check(pair.next(list(dp), list(dw), 119) == null);
        Row otherFire = new Row(WATCH.id, 0, 101, 101, 0);
        pair = linked();
        pair.next(list(rp), list(otherFire), 101);
        check(pair.next(list(dp), list(otherFire), 118) == null);
        pair = linked();
        pair.next(list(rp), list(WATCH), 100);
        pair.next(list(rp), list(otherFire), 101);
        check(pair.next(list(dp), list(otherFire), 118) == null);
        pair = linked();
        pair.next(list(rp), list(rw), 100);
        stop = pair.next(list(dp), list(rw), 118);
        check(!pair.confirm(stop, list(new Row(WATCH.id, 0, 119, 101, 119))));
        check(!pair.confirm(stop, list(dw, w2)));
        System.out.println("AlarmPairTest passed");
    }
}
