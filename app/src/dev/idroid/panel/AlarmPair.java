// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

/** Memory-only correspondence between new one-shot alarms in a live session. */
final class AlarmPair {
    static final int ADD = 1, EDIT = 2, REMOVE = 3, DISMISS = 4;
    static final class Row {
        final UUID id;
        final long value;
        final double modified, fired, dismissed;

        Row(UUID id, long value, double modified) {
            this(id, value, modified, 0, 0);
        }

        Row(UUID id, long value, double modified, double fired, double dismissed) {
            this.fired = fired;
            this.dismissed = dismissed;
            this.id = id;
            this.value = value;
            this.modified = modified;
        }

        boolean same(Row r) {
            return r != null && id.equals(r.id) && value == r.value && modified == r.modified
                    && fired == r.fired && dismissed == r.dismissed;
        }

        boolean ringing() {
            return fired > 0 && dismissed == 0;
        }
    }

    static final class Change {
        final boolean toWatch;
        final int op;
        final Row before, desired;

        Change(boolean toWatch, int op, Row before, Row desired) {
            this.toWatch = toWatch;
            this.op = op;
            this.before = before;
            this.desired = desired;
        }
    }

    private Map<UUID, Row> phone, watch;
    private final Map<UUID, UUID> pairs = new HashMap<>();

    // A session ends on concurrent writes, a missed update or a failed
    // readback. Never infer identity from a matching hour and minute.
    Change next(Map<UUID, Row> p, Map<UUID, Row> w, double now) {
        Map<UUID, Row> oldP = phone, oldW = watch;
        phone = p;
        watch = w;
        if (oldP == null) return null;
        boolean fromPhone = !same(oldP, p);
        boolean fromWatch = !same(oldW, w);
        if (fromPhone == fromWatch) {
            if (fromPhone) {
                // Both switches can drop in the same poll. Preserve only
                // a known pair entering the same firing event together.
                Row a = difference(oldP, p), b = difference(oldW, w);
                if (a == null || b == null || !b.id.equals(pairs.get(a.id))
                        || !a.ringing() || !b.ringing() || a.fired != b.fired
                        || !armed(oldP.get(a.id), oldW.get(b.id))) pairs.clear();
            }
            return null;
        }
        Map<UUID, Row> src = fromPhone ? p : w, prev = fromPhone ? oldP : oldW;
        Map<UUID, Row> dst = fromPhone ? w : p;
        Row changed = difference(prev, src);
        if (changed == null) {
            pairs.clear();
            return null;
        }
        Row old = prev.get(changed.id), desired = src.get(changed.id);
        UUID peer = null;
        if (fromPhone) peer = pairs.get(changed.id);
        else for (Map.Entry<UUID, UUID> e : pairs.entrySet())
            if (e.getValue().equals(changed.id)) peer = e.getKey();
        Row before = dst.get(peer);
        if (old != null && before == null) return null;
        if (old != null && desired != null && desired.ringing()
                && old.value > 0 && (armed(old, before)
                    || (before.ringing() && before.fired == desired.fired))) return null;
        if (peer != null) pairs.remove(fromPhone ? changed.id : peer);
        // Only a fresh stop after observing both alarms ringing can
        // dismiss the other. Never infer intent from a switch turning off.
        if (old != null && old.ringing() && before.ringing() && desired != null
                && old.fired == before.fired && desired.fired == old.fired
                && desired.dismissed >= old.fired && desired.dismissed <= now
                && now - desired.dismissed <= 2 && now - old.fired < 60)
            return new Change(fromPhone, DISMISS, before, null);
        if (changed.value == 0 || (old != null && (old.value == 0 || old.value != before.value))) return null;
        if (desired != null) {
            for (Row r : dst.values())
                if (r != before && Math.abs(r.value) == Math.abs(desired.value)) return null;
            if (old != null && old.value == desired.value) {
                link(fromPhone, desired.id, before.id);
                return null;
            }
        }
        return new Change(fromPhone, old == null ? ADD : desired == null ? REMOVE : EDIT, before, desired);
    }

    private static boolean armed(Row a, Row b) {
        return a != null && b != null && a.value > 0 && a.value == b.value;
    }

    private void link(boolean toWatch, UUID source, UUID target) {
        pairs.put(toWatch ? source : target, toWatch ? target : source);
    }

    boolean confirm(Change c, Map<UUID, Row> result) {
        Map<UUID, Row> prior = c.toWatch ? watch : phone;
        Row changed = difference(prior, result);
        if (changed == null) return false;
        if (c.op == DISMISS) {
            if (!changed.id.equals(c.before.id) || !result.containsKey(changed.id)
                    || changed.fired != c.before.fired || changed.dismissed < changed.fired) return false;
        } else if (c.op == REMOVE) {
            if (result.containsKey(c.before.id) || !c.before.same(changed)) return false;
        } else {
            if (changed.value != c.desired.value || !result.containsKey(changed.id)
                    || (c.op == ADD ? prior.containsKey(changed.id) : !changed.id.equals(c.before.id)))
                return false;
            link(c.toWatch, c.desired.id, changed.id);
        }
        if (c.toWatch) watch = result;
        else phone = result;
        return true;
    }

    static boolean same(Map<UUID, Row> a, Map<UUID, Row> b) {
        if (a.size() != b.size()) return false;
        for (Row r : a.values()) if (!r.same(b.get(r.id))) return false;
        return true;
    }

    private static Row difference(Map<UUID, Row> a, Map<UUID, Row> b) {
        Row result = null;
        for (Row r : b.values()) {
            if (r.same(a.get(r.id))) continue;
            if (result != null) return null;
            result = r;
        }
        for (Row r : a.values()) {
            if (b.containsKey(r.id)) continue;
            if (result != null) return null;
            result = r;
        }
        return result;
    }
}
