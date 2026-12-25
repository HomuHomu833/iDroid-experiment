#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# The ABI tests (tests/abi): programs that record what the kernel answered, run on XNU and
# under ikernel, whose records have to be the same. XNU's are kept in tests/abi/expected,
# written on a Mac (the same sources built for macOS: its kernel is XNU as the firmware's
# is); where ikernel means to differ, tests/abi/deviations.txt says so and why.
# Needs scripts/build-guest.sh to have run (and scripts/build.sh, to run under ikernel).
#   scripts/test-abi.sh [test...]          under ikernel (scripts/run.sh: ANDROID_SERIAL,
#                                          IDROID_TARGET), against the kept records
#   scripts/test-abi.sh xnu [test...]      on this Mac's XNU, against the kept records: what
#                                          says they still hold (another macOS may differ)
#   scripts/test-abi.sh record [test...]   on this Mac's XNU, writing the kept records
cd "$(dirname "$0")/.." || exit 1
mode=ikernel
case "$1" in xnu|record) mode=$1; shift ;; esac
TESTS="$*"
ALL=
if [ -z "$TESTS" ]; then
  ALL=--all  # every test there is: a deviation of none of them is one left behind
  for src in tests/abi/*.c; do TESTS="$TESTS $(basename "${src%.c}")"; done
else
  seen=
  for t in $TESTS; do
    case " $seen " in
      *" $t "*) echo "test-abi.sh: duplicate test: $t" >&2; exit 1 ;;
    esac
    seen="$seen $t"
  done
fi
# Keep the program's status for comparison, but fail if its log cannot be opened.
run_test() {
  status=0
  "$@" || status=$?
}
# A test's records: its lines that begin with "@ ", without that.
cr=$(printf '\r')
records() { LC_ALL=C sed -n "s/$cr//g; s/^@ //p"; }
# A test that did not end well has no record that counts, whatever it wrote before: its
# file gets a last line that is no record of XNU's, and the comparison fails on it.
save_records() {
  records < "$out/$t.out" > "$out/$t.txt" || return 1
  [ "$status" = 0 ] || echo "exit status: $status" >> "$out/$t.txt"
}

if [ "$mode" != ikernel ]; then
  [ "$(uname -sm)" = "Darwin arm64" ] || { echo "test-abi.sh $mode: needs a Mac with Apple silicon (this is $(uname -sm))" >&2; exit 1; }
  out=build/abi/xnu-records
  [ "$mode" = record ] && out=tests/abi/expected
  mkdir -p $out || exit 1
  for t in $TESTS; do
    [ -x "build/abi/xnu/$t" ] || { echo "no build/abi/xnu/$t (scripts/build-guest.sh)" >&2; exit 1; }
    if [ "$mode" = record ]; then
      # The kept record is replaced only by a whole one: a test that ends early leaves it.
      run_test "build/abi/xnu/$t" > "$out/$t.txt.new" 2>&1 || exit 1
      records < "$out/$t.txt.new" > "$out/$t.txt.records" || exit 1
      rm -f "$out/$t.txt.new" || exit 1
      last=$(tail -1 "$out/$t.txt.records") || exit 1
      if [ $status = 0 ] && [ "$last" = "end: reached" ]; then
        scripts/abi-compare.py --check-record "$out/$t.txt.records" || { rm -f "$out/$t.txt.records"; exit 1; }
        [ ! -d "$out/$t.txt" ] || { echo "$out/$t.txt is a directory" >&2; exit 1; }
        mv "$out/$t.txt.records" "$out/$t.txt" || exit 1
        echo "recorded  $t"
      else
        rm -f "$out/$t.txt.records"; echo "CUT SHORT $t (exit $status): tests/abi/expected/$t.txt is left as it was"; exit 1
      fi
    else
      run_test "build/abi/xnu/$t" > "$out/$t.out" 2>&1 || exit 1
      save_records || exit 1
    fi
  done
  [ "$mode" = record ] && exit 0
  exec scripts/abi-compare.py --kernel "this Mac's XNU" tests/abi/expected $out $TESTS
fi

if [ "${IDROID_PREPARE:-}" != skip ]; then
  IDROID_PREPARE=only scripts/run.sh || exit 1
fi
out=build/abi/ikernel-records
mkdir -p $out || exit 1
if [ "${IDROID_TARGET:-shell}" = local ]; then
  . scripts/device.sh
  JOBS="${IDROID_ABI_JOBS:-$(nproc 2>/dev/null || echo 4)}"
  pids=""
  running=0
  run_one() {
    t=$1
    sc="$out/scratch-$t"
    rm -rf "$sc" || return 1
    mkdir -p "$sc" || return 1
    run_test "$IK" --root "$D/root" --scratch "$sc" --panel-port 0 "/usr/local/bin/abi-$t" > "$out/$t.out" 2>&1 || {
      rm -rf "$sc"; return 1
    }
    rm -rf "$sc" || return 1
    save_records
  }
  wait_batch() {
    failed=0
    for p in $pids; do wait "$p" || failed=1; done
    [ "$failed" = 0 ] || exit 1
  }
  for t in $TESTS; do
    run_one "$t" &
    pids="$pids $!"
    running=$((running + 1))
    if [ "$running" -ge "$JOBS" ]; then
      wait_batch
      pids=""
      running=0
    fi
  done
  wait_batch
else
  for t in $TESTS; do
    IDROID_PREPARE=skip run_test scripts/run.sh "/usr/local/bin/abi-$t" > "$out/$t.out" 2>&1 || exit 1
    save_records || exit 1
  done
fi
exec scripts/abi-compare.py $ALL --kernel ikernel --deviations tests/abi/deviations.txt tests/abi/expected $out $TESTS
