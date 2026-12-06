"""nuclei-mcp: FastMCP server exposing the nuclei CLI to agents.

Unlike the Nessus/Burp/MobSF adapters there is no REST API to wrap — nuclei is
a CLI. This adapter owns the processes: start_scan spawns nuclei with a
targets list and `-jsonl -o`, scan_status polls the process and the JSONL so
far, fetch_results delivers the raw JSONL verbatim.

Configuration is environment-only:

    NUCLEI_BIN             nuclei executable path or name      (default "nuclei")
    NUCLEI_MCP_TRANSPORT   stdio (default) | http
    NUCLEI_MCP_HOST        http bind host  (default 127.0.0.1)
    NUCLEI_MCP_PORT        http bind port  (default 8768)
    NUCLEI_MCP_OUTPUT_ROOT optional confinement root for fetch_results dest_path
    NUCLEI_MCP_STATE_DIR   scan state dir  (default ~/.nuclei-mcp/scans)
    NUCLEI_RATE_LIMIT      default -rl     (default 150)
    NUCLEI_EXTRA_FLAGS     optional extra argv tokens appended to every scan
                           (e.g. a -proxy for an upstream Squid)
"""

from __future__ import annotations

import base64
import os
import shlex
from pathlib import Path

from fastmcp import FastMCP

from .runner import DEFAULT_RATE_LIMIT, ScanRunner

# Reports larger than this are never returned inline; the caller must pass
# dest_path (or the adapter must share a filesystem with the agent host).
INLINE_CAP_BYTES = 8 * 1024 * 1024

mcp = FastMCP("nuclei-mcp")

_runner_cache = None


def _runner():
    global _runner_cache
    if _runner_cache is None:
        _runner_cache = ScanRunner(
            bin_argv=[os.environ.get("NUCLEI_BIN", "nuclei")],
            state_dir=os.environ.get("NUCLEI_MCP_STATE_DIR")
                      or (Path.home() / ".nuclei-mcp" / "scans"),
            default_rate_limit=int(os.environ.get("NUCLEI_RATE_LIMIT",
                                                  DEFAULT_RATE_LIMIT)),
            extra_flags=shlex.split(os.environ.get("NUCLEI_EXTRA_FLAGS", "")),
        )
    return _runner_cache


def _resolve_dest(dest_path, scan_id):
    """Resolve a caller-supplied destination, confined to
    NUCLEI_MCP_OUTPUT_ROOT when that root is configured."""
    p = Path(dest_path).expanduser()
    if p.is_dir() or str(dest_path).endswith(("/", "\\")):
        p = p / ("nuclei-scan-%d.jsonl" % int(scan_id))
    p = p.resolve()
    root = os.environ.get("NUCLEI_MCP_OUTPUT_ROOT")
    if root:
        r = Path(root).expanduser().resolve()
        if r != p and r not in p.parents:
            raise ValueError("dest_path escapes NUCLEI_MCP_OUTPUT_ROOT")
    return p


@mcp.tool()
def adapter_info():
    """Nuclei binary identity: version output, path, state dir and defaults.
    Call this first to confirm the adapter is healthy before starting work."""
    r = _runner()
    return {
        "adapter": "nuclei-mcp",
        "scanner": "nuclei",
        "version": r.version(),
        "binary": " ".join(r.bin_argv),
        "state_dir": str(r.state_dir),
        "default_rate_limit": r.default_rate_limit,
        "extra_flags": r.extra_flags,
        "export_formats": ["jsonl"],
        "evidence": "raw JSONL always preserved verbatim; "
                    "-irr adds request/response per result",
    }


@mcp.tool()
def list_scans(limit: int = 50):
    """Scans this adapter has launched, newest last, with status and result
    counts. Use the id for scan_status / stop_scan / fetch_results."""
    out = [_runner().status(s) for s in _runner().list()]
    return out[-max(1, min(int(limit), 500)):]


@mcp.tool()
def start_scan(targets: str, name: str = "", templates: str = "",
               tags: str = "", severity: str = "", rate_limit: int = 0,
               include_rr: bool = False, extra_args: str = ""):
    """Launch a nuclei scan. ``targets`` is a comma- or newline-separated list
    of URLs/hosts — confirm every target is in scope before calling.
    ``templates``/``tags``/``severity`` map to nuclei's -t/-tags/-s; ``rate_limit``
    is -rl (default from NUCLEI_RATE_LIMIT, else 150); ``include_rr`` turns on
    -irr so each result carries its raw request/response evidence; ``extra_args``
    is appended verbatim (advanced, e.g. '-config /path/config.yaml'). Returns
    the scan id handle. The JSONL output lands under the adapter state dir and
    is always preserved verbatim."""
    r = _runner()
    scan = r.start(targets, name=name, templates=templates, tags=tags,
                   severity=severity, rate_limit=rate_limit,
                   include_rr=include_rr, extra_args=extra_args)
    return {"scan_id": scan.id, "name": scan.name, "status": "running",
            "targets": len(scan.targets_path.read_text().splitlines()),
            "output": str(scan.out_path), "argv": scan.argv}


@mcp.tool()
def scan_status(scan_id: int):
    """Scan state (running/completed/failed) plus result and severity counts
    parsed from the JSONL so far. Poll this until 'completed' (or 'failed')
    before fetch_results."""
    return _runner().status(_runner().get(scan_id))


@mcp.tool()
def stop_scan(scan_id: int):
    """Stop a running scan (SIGTERM, then SIGKILL after a grace period).
    Partial results remain fetchable."""
    return _runner().status(_runner().stop(scan_id))


@mcp.tool()
def fetch_results(scan_id: int, dest_path: str = ""):
    """Deliver the raw JSONL report. Writes it to dest_path when the adapter
    shares a filesystem with the agent workspace; otherwise returns it
    base64-encoded inline (refused past 8 MiB — pass dest_path). Partial files
    from a stopped/running scan are delivered with partial: true. The report
    is always delivered verbatim — nothing is filtered or summarized."""
    r = _runner()
    scan = r.get(scan_id)
    data = scan.out_path.read_bytes() if scan.out_path.exists() else b""
    partial = scan.returncode is None
    stats = r.stats(scan)
    if dest_path:
        p = _resolve_dest(dest_path, scan_id)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return {"path": str(p), "bytes": len(data), "partial": partial,
                **stats}
    if len(data) > INLINE_CAP_BYTES:
        raise ValueError(
            "report is %d bytes, over the %d-byte inline cap; pass dest_path "
            "(adapter must share a filesystem with the workspace)"
            % (len(data), INLINE_CAP_BYTES))
    return {"filename": "nuclei-scan-%d.jsonl" % int(scan_id),
            "bytes": len(data), "partial": partial,
            "base64": base64.b64encode(data).decode("ascii"), **stats}


def main():
    transport = os.environ.get("NUCLEI_MCP_TRANSPORT", "stdio").lower()
    if transport == "http":
        mcp.run(transport="http",
                host=os.environ.get("NUCLEI_MCP_HOST", "127.0.0.1"),
                port=int(os.environ.get("NUCLEI_MCP_PORT", "8768")))
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
