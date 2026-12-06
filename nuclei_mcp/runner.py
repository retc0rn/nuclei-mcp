"""Process manager for nuclei scans.

Each scan is one nuclei process: a targets list file, a `-jsonl -o` output
file and a stderr log, all under the adapter state dir. The raw JSONL is the
evidence — it is written verbatim by nuclei and never filtered, summarized or
truncated by the adapter; `fetch_results` delivers it as-is.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

DEFAULT_RATE_LIMIT = 150
STOP_GRACE_SECONDS = 10

SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}


@dataclass
class Scan:
    id: int
    name: str
    argv: list[str]
    targets_path: Path
    out_path: Path
    err_path: Path
    started: float
    proc: subprocess.Popen
    err_log: object = None  # the stderr file handle; closed on finish
    finished_at: float | None = None
    returncode: int | None = None


class ScanRunner:
    """Owns nuclei processes. Thread-unsafe by design: the FastMCP server runs
    in one asyncio loop, so calls are serialized there already."""

    def __init__(self, bin_argv: list[str], state_dir: str | Path,
                 default_rate_limit: int = DEFAULT_RATE_LIMIT,
                 extra_flags: list[str] | None = None):
        if not bin_argv:
            raise ValueError("nuclei binary argv is empty")
        self.bin_argv = list(bin_argv)
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.default_rate_limit = int(default_rate_limit)
        self.extra_flags = list(extra_flags or [])
        self._next = 1
        self._scans: dict[int, Scan] = {}

    # ---- introspection -----------------------------------------------------

    def version(self) -> str:
        try:
            p = subprocess.run([*self.bin_argv, "-version"],
                               capture_output=True, text=True, timeout=30)
        except FileNotFoundError:
            raise RuntimeError("nuclei binary not found: %s"
                               % " ".join(self.bin_argv)) from None
        except subprocess.TimeoutExpired:
            raise RuntimeError("nuclei -version timed out") from None
        return (p.stdout + p.stderr).strip()

    # ---- lifecycle ---------------------------------------------------------

    def start(self, targets: str, name: str = "", templates: str = "",
              tags: str = "", severity: str = "", rate_limit: int = 0,
              include_rr: bool = False, extra_args: str = "") -> Scan:
        lines = [t.strip() for t in targets.replace(",", "\n").splitlines()
                 if t.strip()]
        if not lines:
            raise ValueError("targets is empty")
        if severity:
            bad = [s for s in severity.split(",")
                   if s.strip().lower() not in SEVERITIES]
            if bad:
                raise ValueError("unknown severity %s (allowed: %s)"
                                 % (bad, sorted(SEVERITIES)))
        scan_id = self._next
        self._next += 1
        sdir = self.state_dir / str(scan_id)
        sdir.mkdir(parents=True, exist_ok=True)
        targets_path = sdir / "targets.txt"
        targets_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        out_path = sdir / "output.jsonl"
        err_path = sdir / "stderr.log"

        rl = int(rate_limit) if rate_limit else self.default_rate_limit
        argv = [*self.bin_argv,
                "-l", str(targets_path),
                "-jsonl", "-o", str(out_path),
                "-rl", str(rl),
                # Determinism + etiquette: no automatic template/engine update
                # checks mid-scan; keep stdout clean for the stderr log.
                "-duc", "-silent"]
        if templates:
            argv += ["-t", templates]
        if tags:
            argv += ["-tags", tags]
        if severity:
            argv += ["-s", severity]
        if include_rr:
            # -irr embeds the raw request/response in each JSONL record; ARTEX
            # streams them into its evidence store at ingest time.
            argv += ["-irr"]
        argv += list(self.extra_flags)
        if extra_args:
            argv += shlex.split(extra_args)

        err = open(err_path, "wb")
        try:
            proc = subprocess.Popen(argv, stdout=err, stderr=err)
        except FileNotFoundError:
            err.close()
            raise RuntimeError("nuclei binary not found: %s"
                               % " ".join(self.bin_argv)) from None
        scan = Scan(id=scan_id, name=name or ("nuclei %d" % scan_id),
                    argv=argv, targets_path=targets_path, out_path=out_path,
                    err_path=err_path, started=time.time(), proc=proc,
                    err_log=err)
        self._scans[scan_id] = scan
        return scan

    def _poll(self, scan: Scan) -> None:
        if scan.returncode is None:
            rc = scan.proc.poll()
            if rc is not None:
                scan.returncode = rc
                scan.finished_at = time.time()
                if scan.err_log is not None:
                    try:
                        scan.err_log.close()
                    except Exception:
                        pass
                    scan.err_log = None

    def get(self, scan_id: int) -> Scan:
        try:
            scan = self._scans[int(scan_id)]
        except KeyError:
            raise ValueError("unknown scan id %r (known: %s)"
                             % (scan_id, sorted(self._scans))) from None
        self._poll(scan)
        return scan

    def list(self) -> list[Scan]:
        for s in self._scans.values():
            self._poll(s)
        return list(self._scans.values())

    def stop(self, scan_id: int) -> Scan:
        scan = self.get(scan_id)
        if scan.returncode is None:
            scan.proc.terminate()
            try:
                scan.proc.wait(timeout=STOP_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                scan.proc.kill()
                scan.proc.wait()
            self._poll(scan)
        return scan

    # ---- reporting ---------------------------------------------------------

    @staticmethod
    def stats(scan: Scan) -> dict:
        """Parse the JSONL so far for a result count and severity histogram.
        Tolerates the last line being partially written while nuclei runs."""
        results = 0
        by_severity: dict[str, int] = {}
        if scan.out_path.exists():
            with open(scan.out_path, "r", encoding="utf-8",
                      errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    results += 1
                    sev = str((obj.get("info") or {}).get("severity")
                              or "unknown").lower()
                    by_severity[sev] = by_severity.get(sev, 0) + 1
        return {"results": results, "by_severity": by_severity}

    def status(self, scan: Scan) -> dict:
        running = scan.returncode is None
        state = "running" if running else (
            "completed" if scan.returncode == 0
            else "failed (exit %d)" % scan.returncode)
        out = {
            "scan_id": scan.id,
            "name": scan.name,
            "status": state,
            "returncode": scan.returncode,
            "started": scan.started,
            "finished": scan.finished_at,
            "duration_s": round((scan.finished_at or time.time())
                                - scan.started, 1),
            "targets": len(scan.targets_path.read_text().splitlines()),
            "output": str(scan.out_path),
        }
        out.update(self.stats(scan))
        return out
