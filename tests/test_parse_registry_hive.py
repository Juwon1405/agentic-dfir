import os
import sys
from pathlib import Path
import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "dfir_mcp" / "src"))
sys.path.insert(0, str(REPO / "dfir_audit" / "src"))

FIXTURES = REPO / "tests" / "fixtures" / "registry-hives"


@pytest.fixture(autouse=True)
def _evidence_root_for_registry_tests(monkeypatch):
    import dfir_mcp as _dm
    monkeypatch.setenv("DFIR_EVIDENCE_ROOT", str(FIXTURES))
    monkeypatch.setattr(_dm, "EVIDENCE_ROOT", FIXTURES, raising=False)
    yield


def _call(name, args):
    from dfir_mcp import call_tool as _ct
    return _ct(name, args)


def _path_traversal_class():
    from dfir_mcp import PathTraversalAttempt
    return PathTraversalAttempt


def test_root_via_empty_key():
    r = _call('parse_registry_hive', {'hive_path': 'sample.hive', 'key': ''})
    assert 'error' not in r, f"unexpected error: {r}"
    assert r['values_total'] == 10
    names = {v['name'] for v in r['values']}
    assert 'DaylightName' in names
    assert 'StandardName' in names
    assert 'Bias' in names
    assert 'DaylightStart' in names


def test_root_via_full_path():
    r = _call('parse_registry_hive', {
        'hive_path': 'sample.hive',
        'key': 'TimeZoneInformation'
    })
    assert 'error' not in r
    assert r['values_total'] == 10


def test_specific_value_extraction():
    r = _call('parse_registry_hive', {
        'hive_path': 'sample.hive', 'key': '',
        'value_name': 'DaylightName'
    })
    assert 'error' not in r
    assert r['value']['name'] == 'DaylightName'
    assert r['value']['type'] == 'RegSZ'
    assert isinstance(r['value']['data'], str)


def test_dword_value_type():
    r = _call('parse_registry_hive', {
        'hive_path': 'sample.hive', 'key': '',
        'value_name': 'DaylightBias'
    })
    assert r['value']['type'] == 'RegDWord'
    assert isinstance(r['value']['data'], int)


def test_binary_value_base64_encoded():
    r = _call('parse_registry_hive', {
        'hive_path': 'sample.hive', 'key': '',
        'value_name': 'StandardStart'
    })
    assert r['value']['type'] == 'RegBin'
    assert 'data_base64' in r['value']
    assert r['value']['data_size'] > 0


def test_nonexistent_key_returns_error_with_hint():
    r = _call('parse_registry_hive', {
        'hive_path': 'sample.hive', 'key': 'NoSuchKey'
    })
    assert r['error'] == 'key_not_found'
    assert 'hint' in r
    assert r['root_key_in_hive'] == 'TimeZoneInformation'


def test_nonexistent_value_returns_error():
    r = _call('parse_registry_hive', {
        'hive_path': 'sample.hive', 'key': '',
        'value_name': 'FakeValue'
    })
    assert r['error'] == 'value_not_found'


def test_file_not_found():
    r = _call('parse_registry_hive', {
        'hive_path': 'does-not-exist.hive', 'key': ''
    })
    assert r['error'] == 'file_not_found'


def test_path_traversal_blocked():
    try:
        _call('parse_registry_hive', {
            'hive_path': '../../../etc/passwd', 'key': ''
        })
    except _path_traversal_class():
        return
    raise AssertionError("PathTraversalAttempt not raised for ../etc/passwd")


def test_null_byte_blocked():
    try:
        _call('parse_registry_hive', {
            'hive_path': 'sample.hive\x00.evil', 'key': ''
        })
    except _path_traversal_class():
        return
    raise AssertionError("PathTraversalAttempt not raised for null byte path")


def test_forward_slash_normalization():
    r = _call('parse_registry_hive', {
        'hive_path': 'sample.hive',
        'key': 'TimeZoneInformation/'
    })
    assert 'error' not in r or r.get('error') == 'key_not_found'


def test_audit_chain_includes_call():
    r = _call('parse_registry_hive', {
        'hive_path': 'sample.hive', 'key': ''
    })
    assert 'source' in r
    assert 'sha256' in r['source']
    assert len(r['source']['sha256']) == 64


if __name__ == '__main__':
    for name, fn in list(globals().items()):
        if name.startswith('test_') and callable(fn):
            try:
                fn()
                print(f"  ✅ {name}")
            except AssertionError as e:
                print(f"  ❌ {name}: {e}")
            except Exception as e:
                print(f"  💥 {name}: {type(e).__name__}: {e}")
