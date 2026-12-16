# Incremental reuse between runs

This spike measured reusing per-file analysis and function summaries between
runs on axum and mini-redis with `--deps --dataflow security-deps`, the two
projects named by the issue. Measurements were taken on macOS arm64 with 14
cores and rustc 1.100.1 using the release binary and a fresh cache per
project for each case.

## Before and after

rusi uses the dependency package cache but never reuses workspace code. The
experiment added a per-file unit cache, switched on by an environment
variable, that stored each workspace file's item-level `AnalyzedFile` keyed by
its content hash, cfg facts, a digest of the macro scope table, its report
path and the rusi version. "Before" is a run without that cache and "after"
is a run with it.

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

Do not build workspace reuse at the level of parsed files, and do not extend
it to import resolution, the call graph or the concrete pass. The per-file
unit cache was removed after these measurements: it brought no measurable
gain, and keying it cost every run a SHA-256 digest of every source file and
of every macro pre-pass, whether the cache was used or not. A later
incremental design should target the body stage and the call graph, which
dominate the measured time.

The measurement script is kept as `scripts/eval/incremental_reuse.py`. It
takes the rusi binary, a label for the output file, and optionally one
`NAME=value` environment setting for the runs. Set `RUSI_EVAL_SCRATCH` for its
output directory and `RUSI_INCREMENTAL_PROJECTS` to a directory containing the
`axum` and `mini-redis` checkouts.
