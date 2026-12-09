#!/bin/bash
# test-run: run one xcodebuild test command under a stall watchdog.
# Run it from Gate425/ (the Makefile does): the log dir is relative to the cwd.
#
#   scripts/test-run.sh <label> <stall-minutes> <command...>
#
# - The FULL output (after a header with Xcode/SDK/destination info) goes to build-logs/<label>-<timestamp>.log (gitignored).
# - Every WATCHDOG_INTERVAL seconds (default 60) it prints one progress line:
#   finished/failed test counts and the test currently running.
# - It kills the command when no test has FINISHED for <stall-minutes> (the
#   last started test is named in the message) and exits 124. Before the first
#   test starts (build/boot phase) the clock is "log has not grown for
#   WATCHDOG_BUILD_MINUTES" (default 10) instead, so a slow compile is not a
#   stall. Two faster kills cover a run that is dead before its first test
#: the log shows a UI-testing runner init failure
#   ("Failed to initialize for UI testing"), or the log has not grown AND
#   the command's process tree used ~0% CPU for WATCHDOG_IDLE_MINUTES
#   (default 3). A build that is still working burns CPU and keeps the
#   10-minute window. There is deliberately no overall timeout: a healthy slow run is
#   never killed, a hung one is killed on the stall.
# - Exit code: the command's own, 124 on a stall kill, or 3 when the test host crashed
#   during an otherwise green run (see below). A stall kill AFTER the log already holds
#   the final Swift Testing line ("Test run with N tests ... passed/failed") is not a
#   hung test: it is reported as "xcodebuild did not exit after the run finished" and
#   the exit code comes from that summary line (0 passed, 1 failed), not 124.
# - Crash summary: at the end of EVERY run (passed, failed or killed) it counts
#   the "Restarting after unexpected exit" lines in the log (each is one test-host crash:
#   the Swift Testing summary does NOT count them), prints "TEST HOST CRASHED N time(s)"
#   with the test that was running before each restart and the Gate425*.ips reports
#   in ~/Library/Logs/DiagnosticReports newer than the run start (exception + first app
#   frame; Gate425*.ips), and turns exit 0 into 3. A run is green only with 0 failures AND 0 crashes.
# - Early runner exit: "The test runner exited with code N before finishing running
#   tests" counts the same as a crash: a "TEST RUNNER EXITED EARLY" line, exit 0 turned into 3, and
#   the final "done" line carries crashes=N so a dead host never reads as failed=0 and green.
# - Read-only mode, to check the summary against an existing log without running anything:
#   TEST_RUN_REPORT_LOG=<log> [TEST_RUN_REPORT_SINCE=<epoch>] scripts/test-run.sh
#
# Env for tests of the watchdog itself: WATCHDOG_INTERVAL, WATCHDOG_STALL_SECONDS
# (overrides <stall-minutes>), WATCHDOG_BUILD_MINUTES, WATCHDOG_IDLE_MINUTES
# (WATCHDOG_IDLE_SECONDS overrides it).
set -u

crash_re="Restarting after unexpected exit"
# xcodebuild's wording when the runner process dies mid-run, e.g.
# "The test runner exited with code 0 before finishing running tests." It is the line that
# accompanies a host crash or kill; the Swift Testing/XCTest case counters never see it.
early_exit_re="exited with code [0-9-]+ before finishing running tests"
final_re="Test run with [0-9]+ tests?.* (passed|failed)"

# Crash summary: $1 = log, $2 = run start (epoch). Prints nothing when there was
# no crash; returns 1 when there was one, 0 otherwise.
crash_report() {
    local log="$1" since="$2" n e dir f
    n=$(grep -c "$crash_re" "$log" 2>/dev/null); n=${n:-0}
    e=$(grep -c -E "$early_exit_re" "$log" 2>/dev/null); e=${e:-0}
    [ "$n" -gt 0 ] || [ "$e" -gt 0 ] || return 0
    echo "================================================================"
    if [ "$n" -gt 0 ]; then
        echo "TEST HOST CRASHED $n time(s) - the Swift Testing summary does not count these"
    fi
    if [ "$e" -gt 0 ]; then
        echo "TEST RUNNER EXITED EARLY $e time(s) (before finishing running tests) - the run is NOT green, whatever the case counters say"
    fi
    echo "Test running before each restart (parallel tests: the culprit may be a neighbour):"
    awk -v re="$crash_re" '
        /^◇ Test .* started\.$/ { last = $0; sub(/^◇ Test /, "", last); sub(/ started\.$/, "", last) }
        $0 ~ re { c++; printf "  #%d (log line %d): %s\n", c, NR, (last == "" ? "<none>" : last) }
    ' "$log"
    dir=${DIAGNOSTIC_REPORTS_DIR:-$HOME/Library/Logs/DiagnosticReports}
    echo "Crash reports newer than the run start ($dir):"
    local found=0
    for f in "$dir"/Gate425*.ips; do
        [ -f "$f" ] || continue
        [ "$(stat -f %m "$f")" -ge "$since" ] || continue
        found=1
        echo "  $f"
        tail -n +2 "$f" | python3 -I -c '
import sys, json
try:
    d = json.load(sys.stdin)
    e = d.get("exception", {})
    print("    %s %s" % (e.get("type", "?"), e.get("signal", "")))
    th = d["threads"][d.get("faultingThread", 0)]
    fr = [x for x in th["frames"] if x.get("sourceFile")][:1] or th["frames"][:1]
    for x in fr:
        print("    first frame: %s (%s:%s)" % (x.get("symbol", "?"), x.get("sourceFile", "?"), x.get("sourceLine", "?")))
except Exception:
    print("    (report not parseable; open it)")
' 2>/dev/null
    done
    [ "$found" = 1 ] || echo "  (none found)"
    echo "================================================================"
    return 1
}

# Read-only mode: summarize an existing log, run nothing.
if [ -n "${TEST_RUN_REPORT_LOG:-}" ]; then
    crash_report "$TEST_RUN_REPORT_LOG" "${TEST_RUN_REPORT_SINCE:-0}"; rc=$?
    [ "$rc" = 1 ] && exit 3
    echo "no test-host crash in $TEST_RUN_REPORT_LOG"; exit 0
fi

label=$1; stall_min=$2; shift 2
interval=${WATCHDOG_INTERVAL:-60}
stall_s=${WATCHDOG_STALL_SECONDS:-$((stall_min * 60))}
build_s=$(( ${WATCHDOG_BUILD_MINUTES:-10} * 60 ))
idle_s=${WATCHDOG_IDLE_SECONDS:-$(( ${WATCHDOG_IDLE_MINUTES:-3} * 60 ))}
init_fail_re="Failed to initialize for UI testing"

# A process and all its descendants, as a space-separated pid list.
tree_pids() {
    local all="$1" k
    for k in $(pgrep -P "$1" 2>/dev/null); do all="$all $(tree_pids "$k")"; done
    echo "$all"
}
# Summed %CPU of that tree, whole number (0 when it is gone).
tree_cpu() {
    ps -o %cpu= -p "$(tree_pids "$1" | tr -s ' ' ',' | sed -E 's/^,|,$//g')" 2>/dev/null | awk '{s+=$1} END {printf "%d", s}'
}

mkdir -p build-logs
log="build-logs/${label}-$(date +%Y%m%d-%H%M%S).log"
echo "[$label] log: $log  (stall limit: $((stall_s / 60)) min ${stall_s}s total)"

# Log header: the toolchain and (via TEST_RUN_INFO, set by the Makefile) the
# exact OS/destination the run was pinned to — a log alone says what ran where.
{
    echo "=== test-run $label $(date '+%Y-%m-%d %H:%M:%S') ==="
    xcodebuild -version | tr '\n' ' '; echo
    echo "SDK: macosx $(xcrun --sdk macosx --show-sdk-version 2>/dev/null)"
    [ -n "${TEST_RUN_INFO:-}" ] && echo "$TEST_RUN_INFO"
    echo "command: $*"
    echo "==="
} > "$log"
"$@" >> "$log" 2>&1 &
pid=$!

# XCTest: "Test Case '-[C m]' started/passed/failed/skipped" (a skip is a finished test); Swift Testing:
# "Test m() started" / "Test m() passed after". Suite/run summary lines are
# excluded by anchoring on "Test Case" / "Test <name> (started|passed|failed)".
finished_re="(Test Case '.*' (passed|failed|skipped))|(Test .* (passed|failed) after)"
started_re="(Test Case '.*' started)|(Test .* started\\.)"

started=0; finished=0; failed=0; last=""
last_progress=$(date +%s); last_size=0; last_growth=$last_progress; last_busy=$last_progress
start_ts=$last_progress
killed=0

while kill -0 "$pid" 2>/dev/null; do
    sleep "$interval"
    kill -0 "$pid" 2>/dev/null || break
    now=$(date +%s)
    started=$(grep -cE "$started_re" "$log" 2>/dev/null); started=${started:-0}
    n=$(grep -cE "$finished_re" "$log" 2>/dev/null); n=${n:-0}
    failed=$(grep -cE "(Test Case '.*' failed)|(Test .* failed after)" "$log" 2>/dev/null); failed=${failed:-0}
    last=$(grep -E "$started_re" "$log" 2>/dev/null | tail -n1 | sed -E "s/^[^T]*//" | cut -c1-140)
    size=$(wc -c < "$log" | tr -d ' ')
    [ "$size" != "$last_size" ] && { last_size=$size; last_growth=$now; }
    [ "$n" != "$finished" ] && { finished=$n; last_progress=$now; }
    [ "$(tree_cpu "$pid")" -ge 1 ] && last_busy=$now
    echo "[$label] $(( (now - start_ts) / 60 ))m: started=$started finished=$finished failed=$failed | running: ${last:-<build/boot phase>}"

    if [ "$started" -eq 0 ]; then
        why=""
        if grep -qE "$init_fail_re" "$log" 2>/dev/null; then
            why="the UI-test runner failed to initialize before the first test"
        elif [ $(( now - last_growth )) -ge "$idle_s" ] && [ $(( now - last_busy )) -ge "$idle_s" ]; then
            why="no log output and ~0% CPU for ${idle_s}s before the first test"
        fi
        if [ -n "$why" ]; then
            echo "[$label] STALL: $why. Killing."
            killed=1
            kill "$pid" 2>/dev/null; sleep 5; kill -9 "$pid" 2>/dev/null
            break
        fi
    fi
    if [ "$started" -gt 0 ]; then
        idle=$(( now - last_progress )); limit=$stall_s; what="no test finished"
    else
        idle=$(( now - last_growth )); limit=$build_s; what="no log output before the first test"
    fi
    if [ "$idle" -ge "$limit" ]; then
        echo "[$label] STALL: $what for ${idle}s (limit ${limit}s). Last started test: ${last:-<none>}. Killing."
        killed=1
        kill "$pid" 2>/dev/null; sleep 5; kill -9 "$pid" 2>/dev/null
        break
    fi
done

wait "$pid" 2>/dev/null; rc=$?
[ "$killed" = 1 ] && rc=124
# A stall kill after the final summary line means xcodebuild failed to exit, not a hung test.
final_line=$(grep -E "$final_re" "$log" 2>/dev/null | tail -n1)
if [ "$rc" = 124 ] && [ -n "$final_line" ]; then
    echo "[$label] xcodebuild did not exit after the run finished (killed by the watchdog; not a hung test). Result from the summary line: $final_line"
    case "$final_line" in *" passed "*) rc=0 ;; *) rc=1 ;; esac
fi
finished=$(grep -cE "$finished_re" "$log" 2>/dev/null); failed=$(grep -cE "(Test Case '.*' failed)|(Test .* failed after)" "$log" 2>/dev/null)
crashes=$(grep -cE "$crash_re|$early_exit_re" "$log" 2>/dev/null)
echo "[$label] done in $(( ($(date +%s) - start_ts) / 60 ))m: finished=${finished:-0} failed=${failed:-0} crashes=${crashes:-0} exit=$rc log=$log"
# Optional gate: TEST_RUN_FAIL_ON is an extended regex; any log line matching it and
# not matching TEST_RUN_FAIL_ON_EXCEPT fails an otherwise green run. A Makefile target can use it to make
# a known-bad log line (e.g. a network-guard marker) fail an otherwise green run.
if [ -n "${TEST_RUN_FAIL_ON:-}" ]; then
    hits=$(grep -E "$TEST_RUN_FAIL_ON" "$log" | grep -vE "${TEST_RUN_FAIL_ON_EXCEPT:-^\$}" | sed -E "s/^.*(${TEST_RUN_FAIL_ON})/\1/" | sort | uniq -c | sort -rn)
    if [ -n "$hits" ]; then
        echo "[$label] FAIL: the log matches /$TEST_RUN_FAIL_ON/:"
        echo "$hits" | head -20
        [ "$rc" = 0 ] && rc=1
    fi
fi
grep -E "\*\* TEST (FAILED|SUCCEEDED) \*\*|error: -\[|Test Case .* failed" "$log" | sort -u | head -20
crash_report "$log" "$start_ts" || { [ "$rc" = 0 ] && rc=3; }
exit $rc
