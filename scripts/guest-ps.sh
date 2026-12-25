#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Lists live guest processes: pid, name, CPU ticks, threads (main-thread zombies included).
# An optional exact process name is used by sample-guest.sh.
wanted=$1
for p in /proc/[0-9]*; do
  for t in "$p"/task/*; do
    case "$(readlink "$t/exe" 2>/dev/null)" in
      */ikernel*|*/libikernel.so|*/"libikernel.so (deleted)")
        name=$(cat "$p/comm" 2>/dev/null) || break
        [ -z "$wanted" ] || [ "$name" = "$wanted" ] || break
        stat=$(cat "$p/stat" 2>/dev/null) || break
        # comm is parenthesized and can contain spaces and ')'. Fields after it
        # start at 3 (state), so utime (14) and num_threads (20) are 12 and 18.
        set -- ${stat##*) }
        printf '%s %s cpu %s thr %s\n' "${p#/proc/}" "$name" "${12}" "${18}"
        break ;;
    esac
  done
done
