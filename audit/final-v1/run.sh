#!/usr/bin/env bash
# Focus runs of the final 1.0 review (audit branch only). Called by the `focus` job of
# .github/workflows/system.yml with FOCUS (space-separated modes), LANGS, FILTER and RACE_N set.
set -uo pipefail
OUT="${RUNNER_TEMP:-/tmp}/out"
mkdir -p "$OUT"
DEEP=audit/final-v1/vectors/deep-parent.json
python audit/final-v1/gen_vectors.py --check || { echo "deep-parent.json is stale"; exit 1; }

for mode in $FOCUS; do
  echo "=== focus mode: $mode"
  case "$mode" in
    deep-noattack)
      python conformance/system/run.py -v --langs "$LANGS" --filter '^system/final-v1/deep-parent/noattack-' \
        --json "$OUT/deep-noattack.json" "$DEEP" 2>&1 | tee "$OUT/deep-noattack.log"
      ;;
    deep-strace)
      command -v strace >/dev/null || sudo apt-get install -y -q strace >/dev/null
      for lang in ${LANGS//,/ }; do
        strace -f -qq -s 80 -e trace=unlinkat,readlink,readlinkat -o "$OUT/strace-$lang.txt" \
          python conformance/system/run.py --langs "$lang" --filter '^system/final-v1/deep-parent/noattack-append$' "$DEEP" \
          > "$OUT/strace-run-$lang.log" 2>&1
        echo "--- $lang: $(grep -c 'FSGUARD-SYSTEM PASS' "$OUT/strace-run-$lang.log") pass"
        # The lock probe and every /proc/self/fd read that follows it, per process.
        grep -A3 'fsguard-lock-' "$OUT/strace-$lang.txt" | grep -E 'fsguard-lock|/proc/self/fd' | head -8
      done
      ;;
    deep-race)
      python conformance/system/run.py --race-n "$RACE_N" --langs "$LANGS" --filter "${FILTER:-^system/final-v1/deep-parent/hardlink-}" \
        --json "$OUT/deep-race.json" "$DEEP" > "$OUT/deep-race.log" 2>&1
      grep -E 'FSGUARD-SYSTEM (PASS|FAIL|SKIP|summary)|hits|samples' "$OUT/deep-race.log" | head -80
      ;;
    native-skip)
      command -v strace >/dev/null || sudo apt-get install -y -q strace >/dev/null
      python audit/final-v1/native_skip_probe.py "$LANGS" 2>&1 | tee "$OUT/native-skip.txt"
      ;;
    py-poc)
      python audit/final-v1/py_name_check_poc.py 2>&1 | tee "$OUT/py-poc.txt"
      if [ -n "${OLD_REF:-}" ]; then
        old="$RUNNER_TEMP/old-src"; mkdir -p "$old"
        git fetch -q --depth 1 origin "$OLD_REF" && git archive FETCH_HEAD python/src | tar -x -C "$old"
        echo "=== same cases against $OLD_REF"
        FSGUARD_PY_SRC="$old/python/src" python audit/final-v1/py_name_check_poc.py 2>&1 | tee "$OUT/py-poc-old.txt"
      fi
      ;;
    fgetpath)
      python audit/final-v1/fgetpath_probe.py 2>&1 | tee "$OUT/fgetpath.txt"
      ;;
    *)
      echo "unknown focus mode $mode"; exit 1
      ;;
  esac
done
exit 0
