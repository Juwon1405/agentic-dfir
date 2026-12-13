from __future__ import annotations

import asyncio
import errno
import json
import os
import shutil
import sys
from pathlib import Path

from dfir_agent.investigation import _policy
from dfir_agent.live import _mcp_environment
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main() -> None:
    assert os.geteuid() != 0
    assert {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"}
    assert "ANTHROPIC_API_KEY" not in os.environ
    assert _policy()["version"] == 4
    assert all(
        shutil.which(tool)
        for tool in ("capinfos", "tshark", "fls", "icat", "fsstat", "mmls", "yara")
    )
    assert not Path("/app/.env").exists()
    assert not Path("/app/dfir_agent/src/dfir_agent/docker-canary.txt").exists()
    for directory in ("/evidence", "/app"):
        assert os.statvfs(directory).f_flag & os.ST_RDONLY
        try:
            (Path(directory) / "write-probe").touch(exist_ok=False)
        except OSError as exc:
            assert exc.errno in (errno.EROFS, errno.EACCES)
        else:
            raise AssertionError("Read-only mount accepted a write")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "dfir_mcp.server_stdio"],
        env=_mcp_environment(),
    )
    async with (
        stdio_client(params) as (reader, writer),
        ClientSession(reader, writer) as session,
    ):
        await session.initialize()
        tools = (await session.list_tools()).tools
        assert len({tool.name for tool in tools}) == len(tools) == 120
        response = await session.call_tool(
            "parse_jsonl_events", {"log_path": "events.jsonl"}
        )
        assert not response.isError
        row = json.loads(response.content[0].text)["events"][0]
        assert row["fields"]["action"] == "synthetic"
        hit = await session.call_tool(
            "match_sigma_rules",
            {
                "event_log_path": "events.jsonl",
                "line": row["line"],
                "line_sha256": row["line_sha256"],
                "include_event": False,
            },
        )
        assert not hit.isError and json.loads(hit.content[0].text)["matches"]
        capture = await session.call_tool("pcap_capture_info", {"path": "sample.pcap"})
        assert not capture.isError
        record = json.loads(capture.content[0].text)["records"][0]
        assert record["Number of packets"] == "1"
        print(
            "Verified 120 tools, event parsing, Sigma, capinfos, read-only mounts and offline runtime."
        )


if __name__ == "__main__":
    asyncio.run(main())
