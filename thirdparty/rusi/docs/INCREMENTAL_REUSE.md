# Incremental reuse between runs

This spike measured reusing per-file analysis and function summaries between
runs on axum and mini-redis with `--deps --dataflow security-deps`, the two
projects named by the issue. Measurements were taken on macOS arm64 with 14
cores and rustc 1.100.1 using the release binary and a fresh cache per
project for each case.

## Before and after

The existing code uses the dependency package cache but never reuses workspace
code. The experiment then enabled the hidden per-file unit cache with
`RUSI_INCREMENTAL_FILE_CACHE=1`, which stores each workspace file's
item-level `AnalyzedFile` keyed by content hash, cfg facts, macro scope table
digest, report path and rusi version.

| project | case | before (s) | after (s) |
| --- | --- | ---: | ---: |
| axum | cold run | 14.902 | 15.327 |
| axum | re-run, no change | 11.027 | 11.160 |
| axum | one-line edit inside a function body | 10.995 | 11.141 |
| axum | edit that changes a function signature | 11.018 | 11.183 |
| mini-redis | cold run | 4.167 | 4.082 |
| mini-redis | re-run, no change | 2.930 | 2.845 |
| mini-redis | one-line edit inside a function body | 2.940 | 2.811 |
| mini-redis | edit that changes a function signature | 2.927 | 2.832 |

The per-file unit cache saves workspace parse and lowering work, but that is a
small part of these runs once the dependency package cache is warm. For axum
the one-line body edit takes 11.14 s after the change against 11.16 s for a
re-run with no change, and before the change it took 11.00 s. A one-line body
edit is not clearly cheaper than a cold run: the cold and warm difference is
almost entirely the existing dependency package cache, not the new file unit
cache. Summary fixpoint reuse was not implemented after these measurements,
because the fixpoint is a small part of these runs and the dominant remaining
cost is dependency body lowering, call graph construction and report writing.

## Recommendation

Do not extend this reuse to import resolution, the call graph and the concrete
pass, and do not enable the per-file unit cache by default. The measurement
script is kept as `scripts/eval/incremental_reuse.py`; set
`RUSI_EVAL_SCRATCH` for its output directory and `RUSI_INCREMENTAL_PROJECTS`
to a directory containing the `axum` and `mini-redis` checkouts. The per-file
unit implementation stays behind the hidden
`RUSI_INCREMENTAL_FILE_CACHE=1` option for further experiments. A later
incremental design should target the body stage and the call graph, which
dominate the measured time.
