#!/usr/bin/env bash
# Verify that bundled third-party assets ship their required license texts.
#
#   bash license.test.sh
#
# The plugin itself is MIT-licensed (LICENSE / manifest.json), while the bundled
# nzbget.svg icon comes from dashboard-icons under Apache-2.0. Apache-2.0 §4(a)
# requires distributing a copy of the full Apache-2.0 license text with the
# asset so it reaches recipients in every snapshot.
set -u

PLUGIN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PASS=0
FAIL=0

check() { # name, command...
  local name="$1"; shift
  if "$@"; then
    PASS=$((PASS + 1)); printf '  ok    %s\n' "$name"
  else
    FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$name"
  fi
}

echo "bundled license files:"
check "project MIT LICENSE exists and is a regular file" \
  test -f "$PLUGIN/LICENSE" -a ! -L "$PLUGIN/LICENSE"
check "project LICENSE contains MIT License text" \
  grep -q "MIT License" "$PLUGIN/LICENSE"
check "manifest.json declares MIT license" \
  grep -q '"license": "MIT"' "$PLUGIN/manifest.json"

check "bundled nzbget.svg exists" \
  test -f "$PLUGIN/nzbget.svg" -a ! -L "$PLUGIN/nzbget.svg"
check "LICENSES/Apache-2.0.txt exists and is a regular file" \
  test -f "$PLUGIN/LICENSES/Apache-2.0.txt" -a ! -L "$PLUGIN/LICENSES/Apache-2.0.txt"
check "LICENSES/Apache-2.0.txt contains official Apache-2.0 header" \
  grep -q "Version 2.0, January 2004" "$PLUGIN/LICENSES/Apache-2.0.txt"
check "LICENSES/Apache-2.0.txt contains Redistribution section" \
  grep -q "4. Redistribution." "$PLUGIN/LICENSES/Apache-2.0.txt"
check "LICENSES/Apache-2.0.txt contains END OF TERMS AND CONDITIONS" \
  grep -q "END OF TERMS AND CONDITIONS" "$PLUGIN/LICENSES/Apache-2.0.txt"
check "LICENSES/Apache-2.0.txt is the full license text (not a stub)" \
  python3 -B -c '
import hashlib, pathlib, sys
p = pathlib.Path(sys.argv[1])
data = p.read_bytes()
assert len(data) == 11358, f"unexpected size: {len(data)}"
digest = hashlib.sha256(data).hexdigest()
assert digest == "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30", digest
' "$PLUGIN/LICENSES/Apache-2.0.txt"

check "README.md references nzbget.svg and links to LICENSES/Apache-2.0.txt" \
  python3 -B -c '
import pathlib, re, sys
readme = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r"## Icons\b.*?(?=\n## |\Z)", readme, re.S)
assert m, "missing ## Icons section"
section = m.group(0)
assert "nzbget.svg" in section, "missing nzbget.svg reference"
assert "(LICENSES/Apache-2.0.txt)" in section, "missing link to LICENSES/Apache-2.0.txt"
' "$PLUGIN/README.md"

echo
if [ "$FAIL" -eq 0 ]; then
  echo "license: all $PASS assertions passed"
else
  echo "license: $FAIL of $((PASS + FAIL)) failed"
fi
[ "$FAIL" -eq 0 ]
