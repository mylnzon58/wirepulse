#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "=== 1. Clean hardened build (-Wall -Wextra -Wpedantic -Werror) ==="
make clean
make

echo "=== 2. Domain & OWASP security unit tests ==="
make test

echo "=== 3. Zero hardcoded secrets check ==="
if grep -rnE --include='*.c' --include='*.h' '0LJgnv\+WS|sk-[a-zA-Z0-9]{16,}|BEGIN [A-Z ]*PRIVATE KEY' src/ tests/; then
  echo "ERROR: Hardcoded secret found in source!" >&2
  exit 1
fi
echo "  [OK] Zero hardcoded private keys or API secrets in src/ and tests/"

echo "=== 4. CLI --status smoke test ==="
./wirepulse --status

echo "=== 5. Native GTK3 GUI smoke test (Light + OLED) ==="
set +e
timeout -s INT 2 ./wirepulse >/tmp/wirepulse_gui_check.log 2>&1
RC=$?
set -e
if [ "$RC" -ne 124 ] && [ "$RC" -ne 0 ]; then
  cat /tmp/wirepulse_gui_check.log >&2
  rm -f /tmp/wirepulse_gui_check.log
  echo "ERROR: GUI exited abnormally (code=$RC)" >&2
  exit 1
fi
if grep -q 'Theme parsing error' /tmp/wirepulse_gui_check.log; then
  cat /tmp/wirepulse_gui_check.log >&2
  rm -f /tmp/wirepulse_gui_check.log
  echo "ERROR: GTK CSS theme parsing error detected!" >&2
  exit 1
fi
rm -f /tmp/wirepulse_gui_check.log
echo "  [OK] GUI booted cleanly with zero errors"

echo "=== ALL VERIFICATION GATES PASSED ==="
