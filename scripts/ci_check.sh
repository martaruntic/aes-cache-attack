#!/usr/bin/env bash
# Kratka provera za CI
# Na jednom jezgru napad mora da izvuce kljuc iz T-table zrtve
# i ne sme da ga izvuce iz preload zrtve
# Koristimo isto jezgro jer su CI masine virtuelne i merenje izmedju
# jezgara je tamo previse bucno da bi bilo pouzdan test

set -u
cd "$(dirname "$0")/.."

SOCKET=/tmp/aes_ci.sock
CPU=0
KEYS=3
failed=0

run() {
    local lib=$1 key=$2
    shift 2
    taskset -c "$CPU" build/victim "$lib" "$key" "$SOCKET" > /dev/null &
    local pid=$!
    for _ in $(seq 50); do [ -S "$SOCKET" ] && break; sleep 0.05; done
    taskset -c "$CPU" build/attacker -l "$lib" -s "$SOCKET" -c "$CPU" -v "$CPU" -k "$key" "$@"
    local rc=$?
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    rm -f "$SOCKET"
    return $rc
}

# T-table zrtva, kljuc mora da se izvuce
for i in $(seq "$KEYS"); do
    key=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    if run build/libaes_ttable.so "$key" -n 50000 > /tmp/ci_attack.log; then
        echo "[PASS] T-table kljuc $i izvucen"
    else
        echo "[FAIL] T-table kljuc $i nije izvucen"
        cat /tmp/ci_attack.log
        failed=1
    fi
done

# preload zrtva, kljuc ne sme da se izvuce
key=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
if run build/libaes_preload.so "$key" -n 20000 -m 0 > /tmp/ci_attack.log; then
    echo "[FAIL] preload odbrana, kljuc je izvucen"
    failed=1
else
    echo "[PASS] preload odbrana, kljuc nije izvucen"
fi

exit $failed
