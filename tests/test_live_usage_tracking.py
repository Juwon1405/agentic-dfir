from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dfir_agent" / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dfir_mcp" / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dfir_audit" / "src"))

from dfir_agent.live import LiveRunState




def test_live_run_state_starts_with_zero_token_counters(tmp_path: Path):
    state = LiveRunState(case="case-test", out_dir=tmp_path)
    assert state.input_tokens == 0
    assert state.output_tokens == 0
    assert state.cache_read_tokens == 0
    assert state.cache_creation_tokens == 0




def test_token_counters_accumulate_across_iterations(tmp_path: Path):
    state = LiveRunState(case="case-test", out_dir=tmp_path)

    u1 = SimpleNamespace(
        input_tokens=120,
        output_tokens=80,
        cache_read_input_tokens=0,
        cache_creation_input_tokens=4500,
    )
    u2 = SimpleNamespace(
        input_tokens=40,
        output_tokens=60,
        cache_read_input_tokens=4500,
        cache_creation_input_tokens=0,
    )
    u3 = SimpleNamespace(
        input_tokens=35,
        output_tokens=55,
        cache_read_input_tokens=4500,
        cache_creation_input_tokens=0,
    )

    for usage in (u1, u2, u3):
        state.input_tokens += usage.input_tokens
        state.output_tokens += usage.output_tokens
        state.cache_read_tokens += usage.cache_read_input_tokens
        state.cache_creation_tokens += usage.cache_creation_input_tokens

    assert state.input_tokens == 195
    assert state.output_tokens == 195
    assert state.cache_read_tokens == 9000
    assert state.cache_creation_tokens == 4500




def test_missing_usage_attribute_does_not_crash(tmp_path: Path):
    state = LiveRunState(case="case-test", out_dir=tmp_path)

    resp = SimpleNamespace()
    usage = getattr(resp, "usage", None)
    assert usage is None

    if usage is not None:
        state.input_tokens += getattr(usage, "input_tokens", 0) or 0

    assert state.input_tokens == 0




def test_partial_usage_fields_default_to_zero(tmp_path: Path):
    state = LiveRunState(case="case-test", out_dir=tmp_path)

    usage = SimpleNamespace(input_tokens=100, output_tokens=50)

    state.input_tokens += getattr(usage, "input_tokens", 0) or 0
    state.output_tokens += getattr(usage, "output_tokens", 0) or 0
    state.cache_read_tokens += getattr(usage, "cache_read_input_tokens", 0) or 0
    state.cache_creation_tokens += getattr(usage, "cache_creation_input_tokens", 0) or 0

    assert state.input_tokens == 100
    assert state.output_tokens == 50
    assert state.cache_read_tokens == 0
    assert state.cache_creation_tokens == 0




def test_none_field_value_coerces_to_zero(tmp_path: Path):
    state = LiveRunState(case="case-test", out_dir=tmp_path)

    usage = SimpleNamespace(
        input_tokens=None,
        output_tokens=42,
        cache_read_input_tokens=None,
        cache_creation_input_tokens=None,
    )

    state.input_tokens += getattr(usage, "input_tokens", 0) or 0
    state.output_tokens += getattr(usage, "output_tokens", 0) or 0
    state.cache_read_tokens += getattr(usage, "cache_read_input_tokens", 0) or 0
    state.cache_creation_tokens += getattr(usage, "cache_creation_input_tokens", 0) or 0

    assert state.input_tokens == 0
    assert state.output_tokens == 42
    assert state.cache_read_tokens == 0
    assert state.cache_creation_tokens == 0
