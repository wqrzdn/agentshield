# Performance

Measured with `.venv/bin/python scripts/measure_perf.py` (synthetic inputs from `scripts/perf_inputs.py`),
Python 3.14.4 on Linux (WSL2), single process, wall-clock of `scan_path` (parse, rules,
no rendering). Numbers are indicative, not guarantees; rerun the script on your machine.

| Input | Time | Findings |
|-------|------|----------|
| 100-server config (11 KB) | ~0.007 s | 75 |
| 1,000-server config (115 KB) | ~0.08 s | 750 |
| 5,000-server config (580 KB) | ~0.41 s | 3,750 |
| Tree of 2,000 project directories (200 contain an `.mcp.json`) | ~0.08 s | 200 |

Scaling is roughly linear in the number of servers. Config files larger than the parser size
limit are rejected with a documented error rather than scanned (see LIMITATIONS.md), so very
large single files are bounded by that limit.

## Budget tests

`tests/unit/test_performance.py` (slow-marked, part of the gate) asserts a 1,000-server config
scans in under 3 s, a 2,000-directory tree in under 5 s, and that 8x more servers costs less
than 40x the time. The budgets are about 50x the measured times so they catch accidental
quadratic behaviour, not machine noise. They are not a performance claim.
