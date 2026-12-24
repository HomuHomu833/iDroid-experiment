// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"testing"
	"time"

	"github.com/blacktop/go-plist"
)

func TestWatchTimerEvent(t *testing.T) {
	trigger := time.Unix(1800000000, 0).UTC()
	for _, tc := range []struct {
		name             string
		fired, dismissed int
		want             bool
	}{
		{"firing", 0, -1, true}, {"repeated", 0, -10, true}, {"dismissed", 0, 1, false}, {"older", -3, -4, false},
	} {
		timer := map[string]any{"MTTimerFiredDate": trigger.Add(time.Duration(tc.fired) * time.Second)}
		if tc.name != "firing" {
			timer["MTTimerDismissedDate"] = trigger.Add(time.Duration(tc.dismissed) * time.Second)
		}
		data, err := plist.Marshal(map[string]any{
			"MTTimerLastTriggerDate": trigger,
			"MTTimers":               map[string]any{"MTTimers": []any{map[string]any{"$MTTimer": timer}}},
		}, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		got, err := watchTimerEvent(data)
		if err != nil || got.Equal(trigger) != tc.want {
			t.Fatalf("%s: %v, %v", tc.name, got, err)
		}
	}
	if _, err := watchTimerEvent([]byte("bplist00")); err == nil {
		t.Fatal("accepted partial data")
	}
}

func TestWatchAlarmEvent(t *testing.T) {
	trigger := time.Unix(1800000000, 0).UTC()
	earlier := trigger.Add(-time.Minute)
	for _, tc := range []struct {
		name                          string
		fired, dismissed, timer, want time.Time
	}{
		{"disabled while ringing", trigger, time.Time{}, time.Time{}, trigger},
		{"repeated alarm", trigger, earlier, time.Time{}, trigger},
		{"dismissed", trigger, trigger, time.Time{}, time.Time{}},
		{"stale entry", earlier, time.Time{}, time.Time{}, time.Time{}},
		{"newer alarm", trigger, earlier, earlier, trigger},
		{"newer timer", trigger, earlier, trigger.Add(time.Minute), trigger.Add(time.Minute)},
		{"dismissed alarm and active timer", trigger, trigger, earlier, earlier},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alarm := map[string]any{"MTAlarmEnabled": false, "MTAlarmFireDate": tc.fired}
			if !tc.dismissed.IsZero() {
				alarm["MTAlarmDismissDate"] = tc.dismissed
			}
			domain := map[string]any{"MTAlarmLastTriggerDate": trigger,
				"MTAlarms": map[string]any{"MTAlarms": []any{map[string]any{"$MTAlarm": alarm}}}}
			if !tc.timer.IsZero() {
				domain["MTTimerLastTriggerDate"] = tc.timer
				domain["MTTimers"] = map[string]any{"MTTimers": []any{map[string]any{"$MTTimer": map[string]any{"MTTimerFiredDate": tc.timer}}}}
			}
			data, err := plist.Marshal(domain, plist.BinaryFormat)
			if err != nil {
				t.Fatal(err)
			}
			got, err := watchTimerEvent(data)
			if err != nil || !got.Equal(tc.want) {
				t.Fatalf("got %v, %v, want %v", got, err, tc.want)
			}
		})
	}
}
