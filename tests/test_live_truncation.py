import sys

from dfir_agent.live import (
    _truncate_tool_result,
    _MCP_RESULT_CHAR_CAP,
    _TRUNCATION_NOTICE,
    _with_cache_breakpoint,
)


def test_small_result_is_unchanged():
    text = '{"findings": [{"id": "F-001", "severity": "high"}]}'
    assert _truncate_tool_result(text) == text


def test_result_exactly_at_cap_is_unchanged():
    text = "x" * _MCP_RESULT_CHAR_CAP
    assert _truncate_tool_result(text) == text


def test_oversized_result_is_truncated_with_notice():
    text = "A" * (_MCP_RESULT_CHAR_CAP + 5000)
    result = _truncate_tool_result(text)
    assert result[:_MCP_RESULT_CHAR_CAP] == text[:_MCP_RESULT_CHAR_CAP]
    assert result.endswith(_TRUNCATION_NOTICE)
    assert len(result) == _MCP_RESULT_CHAR_CAP + len(_TRUNCATION_NOTICE)


def test_truncation_notice_steers_toward_narrowing():
    notice = _TRUNCATION_NOTICE.lower()
    assert "limit" in notice
    assert "truncated" in notice
    assert "do not" in notice or "don't" in notice


def test_custom_cap_is_respected():
    text = "Z" * 100
    result = _truncate_tool_result(text, cap=50)
    assert result[:50] == "Z" * 50
    assert result.endswith(_TRUNCATION_NOTICE)




def test_cache_breakpoint_tags_last_tool():
    tools = [
        {"name": "a", "input_schema": {}},
        {"name": "b", "input_schema": {}},
    ]
    out = _with_cache_breakpoint(tools)
    assert "cache_control" not in out[0]
    assert out[-1]["cache_control"] == {"type": "ephemeral"}


def test_cache_breakpoint_does_not_mutate_input():
    tools = [{"name": "only", "input_schema": {}}]
    _with_cache_breakpoint(tools)
    assert "cache_control" not in tools[0], "original tool dict mutated"


def test_cache_breakpoint_empty_is_noop():
    assert _with_cache_breakpoint([]) == []


if __name__ == "__main__":
    import pytest
    sys.exit(pytest.main([__file__, "-v"]))
