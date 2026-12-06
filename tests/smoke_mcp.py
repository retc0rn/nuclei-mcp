"""End-to-end smoke test: real MCP transport (HTTP) -> nuclei-mcp adapter ->
fake nuclei process -> JSONL report written into a workspace dir, verbatim.

Run with the repo venv:  .venv/Scripts/python tests/smoke_mcp.py
"""

import asyncio
import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from fastmcp import Client

from nuclei_mcp.runner import ScanRunner
from nuclei_mcp.server import mcp
import nuclei_mcp.server as srv

FAKE = Path(__file__).parent / "fake_nuclei.py"
PORT = 18768


class SmokeTest(unittest.TestCase):
    def test_full_loop_over_mcp_http(self):
        tmp = tempfile.TemporaryDirectory()
        state_dir = Path(tmp.name) / "state"
        ws = Path(tmp.name) / "workspace"
        ws.mkdir()

        # Adapter configured against the fake binary; dest_path confined to ws.
        srv._runner_cache = ScanRunner([sys.executable, str(FAKE)], state_dir)
        os.environ["NUCLEI_MCP_OUTPUT_ROOT"] = str(ws)

        server_thread = threading.Thread(
            target=lambda: mcp.run(transport="http",
                                   host="127.0.0.1", port=PORT),
            daemon=True)
        server_thread.start()
        url = "http://127.0.0.1:%d/mcp" % PORT
        for _ in range(50):  # wait for the listener
            try:
                import urllib.request
                urllib.request.urlopen(url, timeout=1)
                break
            except Exception:
                time.sleep(0.1)

        dest = str(ws / "imports" / "nuclei-smoke.jsonl")

        async def drive():
            async with Client(url) as client:
                tools = await client.list_tools()
                names = sorted(t.name for t in tools)
                print("TOOLS:", names)
                assert "start_scan" in names and "fetch_results" in names

                r = await client.call_tool("adapter_info", {})
                info = json.loads(r.content[0].text)
                print("INFO:", info)
                assert info["scanner"] == "nuclei"
                assert "v3.4.5" in info["version"]

                r = await client.call_tool(
                    "start_scan", {"targets": "https://app.example.com",
                                   "name": "smoke", "include_rr": True})
                started = json.loads(r.content[0].text)
                print("STARTED:", started)
                scan_id = started["scan_id"]

                # poll until completed
                for _ in range(60):
                    r = await client.call_tool("scan_status",
                                               {"scan_id": scan_id})
                    status = json.loads(r.content[0].text)
                    if status["status"] != "running":
                        break
                    await asyncio.sleep(0.25)
                print("STATUS:", status)
                assert status["status"] == "completed"
                assert status["results"] == 2
                assert status["by_severity"] == {"critical": 1, "info": 1}

                r = await client.call_tool(
                    "fetch_results", {"scan_id": scan_id, "dest_path": dest})
                fetched = json.loads(r.content[0].text)
                print("FETCHED:", fetched)
                assert fetched["partial"] is False

                # dest_path confinement must refuse escapes
                try:
                    await client.call_tool(
                        "fetch_results",
                        {"scan_id": scan_id,
                         "dest_path": str(ws.parent / "escape.jsonl")})
                    raise AssertionError("escape was not refused")
                except Exception as e:
                    assert "OUTPUT_ROOT" in str(e) or "escapes" in str(e)

                return fetched

        fetched = asyncio.run(drive())

        # The report landed in the workspace, verbatim JSONL with evidence.
        data = Path(dest).read_bytes()
        lines = [json.loads(l) for l in data.decode().splitlines()]
        assert len(lines) == 2
        assert lines[0]["template-id"] == "cve-2021-9999"
        assert "request" in lines[0] and "response" in lines[0]
        assert lines[1]["template-id"] == "tech-detect"
        print("REPORT BYTES:", fetched["bytes"], "->", dest)
        print("SMOKE OK")

        tmp.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=2)
