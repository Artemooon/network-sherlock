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
for step in range(6):
    result = subprocess.run(
        [helper, "-demo", "-watch"], input=state, capture_output=True,
        check=True, timeout=10
    )
    report = json.loads(result.stdout)
    assert report["mode"] == "demo" and report["version"] == 1
    capture = report["capture"]
    assert capture["count"] == step + 1
    cards = {card["id"]: card["state"] for card in report["cards"]}
    sections = {section["id"]: section for section in report["sections"]}
    assert sections["activity"]["rows"] and sections["retransmits"]["rows"]
    assert sections["lan"]["rows"]
    if step == 0:
        assert capture.get("working") and not capture.get("active")
        assert cards == {"vpn": "neutral", "dns": "good", "tcp": "good"}
    elif step == 1:
        assert capture["active"]["kind"] == "dns"
        assert capture["active"]["try_next"]
        assert any("tunnel-like interface" in item for item in capture["active"]["evidence"])
        assert cards == {"vpn": "good", "dns": "bad", "tcp": "good"}
        assert sections["gateway-note"]["status"] == "observed"
    elif step in (2, 5):
        assert not capture.get("active") and capture["recent"][-1]["recovered"]
        assert capture["recent"][-1]["kind"] == ("dns" if step == 2 else "upstream")
        assert report.get("demo_complete", False) == (step == 5)
    else:
        assert cards["dns"] == "good" and cards["tcp"] == "bad"
        if step == 3:
            assert not capture.get("active")
        else:
            assert capture["active"]["kind"] == "upstream"
    state = json.dumps(capture).encode()
    print(report["findings"][0]["title"])

# Exercise the same extended replay the SwiftUI app launches.
state = b""
for step in range(16):
    result = subprocess.run(
        [helper, "-demo-vpn", "-watch"], input=state, capture_output=True,
        check=True, timeout=10
    )
    report = json.loads(result.stdout)
    assert report["mode"] == "demo" and report["capture"]["count"] == step + 1
    assert report.get("demo_complete", False) == (step == 15)
    state = json.dumps(report["capture"]).encode()

invalid = subprocess.run([helper, "-demo", "-probe"], capture_output=True, timeout=10)
assert invalid.returncode != 0 and not invalid.stdout

invalid_state = subprocess.run(
    [helper, "-demo", "-watch"], input=b"invalid", capture_output=True, timeout=10
)
assert invalid_state.returncode != 0 and not invalid_state.stdout
print("Helper smoke test passed.")
PY
