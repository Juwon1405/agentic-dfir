# Pending tests

`test_extended_mcp.py` targets earlier function names that the current
registry does not expose (`parse_evtx`, `volatility_summary` and
`duckdb_timeline_correlate`). For Windows event logs, use `analyze_event_logs`
on exported JSON or the `sift_evtxecmd_filter_eids` adapter on EVTX files.
For memory analysis, use the typed `sift_vol3_*` adapters. For timeline
correlation, use `correlate_timeline`.

The active [Sigma tests](../test_sigma_matcher.py) cover the public rule
pack and JSON Lines checks. The test runner excludes this directory.
Move a pending test into `tests/` once the registered tool and expected
behavior match the test.
