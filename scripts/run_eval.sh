#!/usr/bin/env bash
# Evaluation of the attack.
#
#   1. correctness of all AES implementations
#   2. attack on T-table AES, TRIALS random keys, two placements:
#        same-core:  victim and attacker share one CPU
#        cross-core: victim and attacker on different CPUs
#      The attacker stops by itself when it is confident (vote margin),
#      the real key is only used afterwards to check the answer.
#   3. the same attack against the preload countermeasure (fixed budget)
#   4. reload time histograms (for results/histogram.png)
#   5. speed of every implementation
#
# Usage: scripts/run_eval.sh [trials]   (default 10)
# Results go to results/.

set -u
cd "$(dirname "$0")/.."

TRIALS=${1:-10}
PRELOAD_BUDGET=100000
MAX_ENCRYPTIONS=200000
SOCKET=/tmp/aes_eval.sock
OUT=results
mkdir -p "$OUT"

CPUS=$(nproc)
VICTIM_PID=""

cleanup() {
    [ -n "$VICTIM_PID" ] && kill "$VICTIM_PID" 2>/dev/null
    rm -f "$SOCKET"
}
trap cleanup EXIT

start_victim() {   # lib key cpu
    taskset -c "$3" build/victim "$1" "$2" "$SOCKET" > /dev/null &
    VICTIM_PID=$!
    for _ in $(seq 50); do
        [ -S "$SOCKET" ] && return 0
        sleep 0.05
    done
    echo "victim did not start" >&2
    exit 1
}

stop_victim() {
    kill "$VICTIM_PID" 2>/dev/null
    wait "$VICTIM_PID" 2>/dev/null
    VICTIM_PID=""
    rm -f "$SOCKET"
}

random_key() {
    od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
}

# run_attack lib victim_cpu attacker_cpu key extra_args... -> prints attacker output
run_attack() {
    local lib=$1 vcpu=$2 acpu=$3 key=$4
    shift 4
    start_victim "$lib" "$key" "$vcpu"
    taskset -c "$acpu" build/attacker -l "$lib" -s "$SOCKET" -c "$acpu" -v "$vcpu" -k "$key" "$@"
    stop_victim
}

echo "== machine"
{
    echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')"
    echo "virtualized: $(grep -q hypervisor /proc/cpuinfo && echo yes || echo no)"
    echo "kernel: $(uname -r)"
    echo "date: $(date -u +%Y-%m-%d)"
} | tee "$OUT/machine.txt"

echo
echo "== correctness"
build/test_aes build/libaes_ni.so build/libaes_ttable.so build/libaes_preload.so | tee "$OUT/correctness.txt"

placements=("same-core 0 0")
if [ "$CPUS" -ge 2 ]; then
    placements+=("cross-core 0 1")
fi

summary="$OUT/summary.md"
{
    echo "| target | placement | runs | key recovered | encryptions (median) | min | max | time (median) | lines seen as used |"
    echo "|---|---|---|---|---|---|---|---|---|"
} > "$summary"

median() {
    sort -n | awk '{ a[NR] = $1 } END { if (NR == 0) print "-"; else if (NR % 2) print a[(NR + 1) / 2]; else print (a[NR / 2] + a[NR / 2 + 1]) / 2 }'
}

for p in "${placements[@]}"; do
    read -r name vcpu acpu <<< "$p"
    echo
    echo "== T-table, $name, $TRIALS random keys"
    log="$OUT/ttable_${name}.log"
    : > "$log"
    ok=0
    for t in $(seq "$TRIALS"); do
        key=$(random_key)
        res=$(run_attack build/libaes_ttable.so "$vcpu" "$acpu" "$key" -n "$MAX_ENCRYPTIONS")
        echo "$res" >> "$log"
        echo "---" >> "$log"
        n=$(echo "$res" | sed -n 's/.*encryptions: \([0-9]*\) in \([0-9.]*\) s/\1/p')
        s=$(echo "$res" | sed -n 's/.*encryptions: \([0-9]*\) in \([0-9.]*\) s/\2/p')
        used=$(echo "$res" | sed -n 's/.*used: \([0-9.]*\)%.*/\1/p')
        if echo "$res" | grep -q "KEY RECOVERED"; then
            ok=$((ok + 1))
            echo "$n $s $used" >> "$log.ok"
            echo "  run $t: key recovered after $n encryptions ($s s)"
        else
            echo "  run $t: FAILED after $n encryptions"
        fi
    done
    if [ -f "$log.ok" ]; then
        med_n=$(cut -d' ' -f1 "$log.ok" | median)
        min_n=$(cut -d' ' -f1 "$log.ok" | sort -n | head -1)
        max_n=$(cut -d' ' -f1 "$log.ok" | sort -n | tail -1)
        med_s=$(cut -d' ' -f2 "$log.ok" | median)
        med_u=$(cut -d' ' -f3 "$log.ok" | median)
        rm -f "$log.ok"
    else
        med_n=-; min_n=-; max_n=-; med_s=-; med_u=-
    fi
    echo "| T-table | $name | $TRIALS | $ok/$TRIALS | $med_n | $min_n | $max_n | ${med_s} s | ${med_u}% |" >> "$summary"
done

for p in "${placements[@]}"; do
    read -r name vcpu acpu <<< "$p"
    echo
    echo "== T-table + preload, $name, $PRELOAD_BUDGET encryptions"
    key=$(random_key)
    res=$(run_attack build/libaes_preload.so "$vcpu" "$acpu" "$key" -n "$PRELOAD_BUDGET" -m 0)
    echo "$res" > "$OUT/preload_${name}.log"
    echo "$res" | grep -E "used|correct bytes"
    correct=$(echo "$res" | sed -n 's/.*last round key: \([0-9]*\)\/16.*/\1/p')
    used=$(echo "$res" | sed -n 's/.*used: \([0-9.]*\)%.*/\1/p')
    status="no ($correct/16 bytes)"
    echo "$res" | grep -q "KEY RECOVERED" && status="yes"
    echo "| T-table + preload | $name | 1 | $status | $PRELOAD_BUDGET (budget) | - | - | - | ${used}% |" >> "$summary"
done

echo
echo "== reload time histograms (20000 encryptions each)"
for p in "${placements[@]}"; do
    read -r name vcpu acpu <<< "$p"
    for lib in ttable preload; do
        run_attack "build/libaes_${lib}.so" "$vcpu" "$acpu" "$(random_key)" \
            -n 20000 -m 0 -o "$OUT/hist_${lib}_${name}.csv" > /dev/null
        echo "  $OUT/hist_${lib}_${name}.csv"
    done
done
if python3 -c "import matplotlib" 2>/dev/null; then
    python3 scripts/plot_histogram.py "$OUT" && echo "  $OUT/histogram.png"
fi

echo
echo "== speed"
build/bench build/libaes_ni.so build/libaes_ttable.so build/libaes_preload.so | tee "$OUT/speed.txt"

echo
echo "== summary"
cat "$summary"
