"""Fake nuclei binary for tests: parses argv, emits canned JSONL results.

Invoked as `python tests/fake_nuclei.py ...` by ScanRunner in tests. Emulates:
  -version            prints a version line
  -l <targets file>   one canned critical + one canned info result per target
  -o <out>            writes JSONL to <out>
  -irr                adds raw request/response to each record
A short delay before writing keeps the process alive so status polling can
observe a "running" scan.
"""

import json
import sys
import time
from pathlib import Path


def main():
    argv = sys.argv[1:]
    if "-version" in argv:
        print("nuclei version v3.4.5 (fake)")
        return 0
    out = Path(argv[argv.index("-o") + 1]) if "-o" in argv else None
    targets_file = Path(argv[argv.index("-l") + 1])
    irr = "-irr" in argv
    targets = [t.strip() for t in targets_file.read_text().splitlines()
               if t.strip()]

    time.sleep(1.0)  # keep alive so a poll can see "running"

    lines = []
    for t in targets:
        for i, (tpl, sev) in enumerate((("cve-2021-9999", "critical"),
                                        ("tech-detect", "info"))):
            rec = {
                "template-id": tpl,
                "info": {"name": tpl + " template", "severity": sev},
                "host": t,
                "matched-at": t + "/path/%d" % i,
                "matcher-name": "status",
                "extracted-results": ["a", "b"],
                "ip": "10.0.0.9",
                "timestamp": "2026-01-01T00:00:00Z",
                "curl-command": "curl -X GET " + t,
            }
            if irr:
                rec["request"] = ("GET /path/%d HTTP/1.1\r\nHost: example\r\n\r\n" % i)
                rec["response"] = ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            lines.append(json.dumps(rec))
    if out:
        out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
