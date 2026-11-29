#!/bin/sh
# 依次跑 audit/repro_*.py，汇总每条的退出码。
# 用法：sh audit/run_all.sh          # repro_08 默认 SKIP
#       HEAVY=1 sh audit/run_all.sh  # 连 repro_08 --heavy 一起跑（需 ~1.1 GiB 内存）
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
fail=0
for f in "$DIR"/repro_*.py; do
    case "$f" in
        *repro_08*)
            [ "${HEAVY:-0}" = "1" ] || { echo "=== SKIP $f (HEAVY=1 才跑)"; continue; }
            set -- --heavy
            ;;
        *) set -- ;;
    esac
    echo "=== $f"
    python3 "$f" "$@"
    rc=$?
    echo "--- exit=$rc"
    [ "$rc" -eq 0 ] || fail=$((fail + 1))
done
echo "=== 有非零退出的脚本数：$fail"
exit "$fail"
