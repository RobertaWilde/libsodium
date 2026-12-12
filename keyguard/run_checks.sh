#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
mkdir -p evidence

make clean
make all 2>&1 | tee evidence/build.txt
make check 2>&1 | tee evidence/check.txt
./bench --budget=1.2 --rounds=9 2>&1 | tee evidence/benchmark.txt

{
    for run in $(seq 1 30); do
        printf 'zeroize-run=%02d ' "$run"
        ./test_zeroize
    done
} 2>&1 | tee evidence/zeroize-repeat.txt

{
    for run in $(seq 1 5); do
        printf 'week-run=%02d ' "$run"
        ./test_leak
    done
} 2>&1 | tee evidence/week-repeat.txt

./soak --cycles=0 --seconds=30 2>&1 | tee evidence/soak-30s.txt

make check-asan 2>&1 | tee evidence/asan.txt
make check-tsan 2>&1 | tee evidence/tsan.txt

make clean
make check > evidence/final-check.txt 2>&1

echo "KEYGUARD_EVIDENCE_COMPLETE"
