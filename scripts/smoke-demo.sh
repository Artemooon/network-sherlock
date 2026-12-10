#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 path/to/network-sherlock" >&2
  exit 2
fi

python3 - "$1" <<'PY'
import json
import subprocess
import sys

helper = sys.argv[1]
state = b""
for step in range(4):
    result = subprocess.run(
        [helper, "-demo", "-watch"], input=state, capture_output=True,
        check=True, timeout=10
    )
    report = json.loads(result.stdout)
    assert report["mode"] == "demo" and report["version"] == 1
    capture = report["capture"]
    assert capture["count"] == step + 1
    if step == 0:
        assert capture.get("working") and not capture.get("active")
    elif step in (1, 2):
        assert capture["active"]["kind"] == "dns"
        assert any("tunnel-like interface" in item for item in capture["active"]["evidence"])
    else:
        assert report["demo_complete"] and not capture.get("active")
        assert capture["recent"][-1]["kind"] == "dns"
        assert capture["recent"][-1]["recovered"]
    state = json.dumps(capture).encode()
    print(report["findings"][0]["title"])

invalid = subprocess.run([helper, "-demo", "-probe"], capture_output=True, timeout=10)
assert invalid.returncode != 0 and not invalid.stdout

invalid_state = subprocess.run(
    [helper, "-demo", "-watch"], input=b"invalid", capture_output=True, timeout=10
)
assert invalid_state.returncode != 0 and not invalid_state.stdout
print("Helper smoke test passed.")
PY
