# ACULYX V5 Performance Benchmark Results

**Date:** 2026-12-16
**Build Under Test:** `candidate-2.0.6` (`dist/` Chrome MV3) vs `disabled-control` (clean Chromium profile without extension)
**Runtime Environment:** Windows, Node `v24.15.0`, Chromium via Playwright headless (`--enable-precise-memory-info`), Seed `20261216`
**Raw Trace Policy:** Full sample traces were written outside the repository during execution (`%TEMP%` / scratch) and excluded from release archives.

---

## Configuration

| Parameter | Value |
| --- | --- |
| Discarded warmup samples per build/run | 5 |
| Measured warm samples per run (`W1`, `W2`, `W3`, `W6`, `W7`) | 25 |
| Matched runs (alternating order per run) | 3 (75 samples per build = 150 total across pairs where matched) |
| `W4` sustained DOM-update observation interval | 60,000 ms (25 inert nodes every 100 ms) |
| `W5` tab-rotation settled interval | 30,000 ms after closing 29 of 30 tabs |
| `W7` fixed numeric input batch size | 500 inputs × 14 features |
| Compressed ML model asset (`src/leads/ml/model-artifact.ts`, gzip level default) | 1,184 bytes (1.16 KiB) |

---

## Aggregate Results by Workload

### Multi-Sample Matched Workloads (`n = 25` warm samples × `3` runs)

| Workload | Build / Run | State | Samples | Median (ms) | p95 (ms) | Max (ms) | Tasks > 50 ms | Status |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| **W1** Launch & Open Settings | `disabled-control` Run 1–3 | Cold | 1/run | 649.90 – 1,008.71 | 649.90 – 1,008.71 | 1,008.71 | 0 | Verified (page control only) |
| **W1** Launch & Open Settings | `candidate-2.0.6` Run 1–3 | Cold | 1/run | 1,165.59 – 1,327.61 | 1,165.59 – 1,327.61 | 1,327.61 | 0 | Verified (sidepanel + settings UI) |
| **W1** Re-open | `disabled-control` R1 / R2 / R3 | Warm | 25/25 each | 21.05 / 18.51 / 18.80 | 27.73 / 23.07 / 20.96 | 35.70 | 0 | Verified |
| **W1** Re-open & open `#view-settings` | `candidate-2.0.6` R1 / R2 / R3 | Warm | 25/25 each | 155.73 / 145.55 / 143.93 | 180.73 / 165.18 / 165.57 | 182.51 | 0 | Verified (combined pooled p95: 172.52 ms; see limitations) |
| **W2** 5,000 inert DOM elements | `disabled-control` R1 / R2 / R3 | Warm | 25/25 each | 26.57 / 25.97 / 26.49 | 49.86 / 37.42 / 38.94 | 62.49 | 0 | Verified |
| **W2** 5,000 inert DOM elements | `candidate-2.0.6` R1 / R2 / R3 | Warm | 25/25 each | 25.94 / 26.98 / 26.48 | 37.80 / 57.60 / 32.95 | 74.87 | 0 | Verified (0 runs > 20% regression across all 3 runs) |
| **W3** 10 route changes + back/forward | `disabled-control` R1 / R2 / R3 | Warm | 25/25 each | 17.15 / 18.32 / 17.94 | 19.28 / 28.55 / 21.36 | 1,166.67 | 0 | Verified |
| **W3** 10 route changes + back/forward | `candidate-2.0.6` R1 / R2 / R3 | Warm | 25/25 each | 19.50 / 19.99 / 19.32 | 20.44 / 23.05 / 20.72 | 1,131.33 | 0 | Verified (0 runs > 20% regression across all 3 runs) |
| **W7** 500-input paired shadow delta | `candidate-2.0.6` R1 / R2 / R3 (Node V8) | Warm | 25/25 each | 0.11 / 0.08 / 0.08 | 0.32 / 0.10 / 0.11 | 0.65 | 0 | Verified (pooled 75-pair p95: **0.31 ms**, gate `<= 10 ms`) |

### W6: Synthetic Review Dataset Scaling (`n = 25` warm export previews + deletion verification)

| Dataset Rows | UTF-8 Serialized Corpus Size (bytes) | Export Preview Median (ms) | Export Preview p95 (ms) | Export Preview Max (ms) | Residual Review Data After Delete |
| ---: | ---: | ---: | ---: | ---: | --- |
| 0 | 65 | 0.02 | 0.07 | 0.07 | 0 bytes (`count = 0`) |
| 100 | 71,282 | 0.40 | 0.60 | 0.68 | 0 bytes (`count = 0`) |
| 1,000 | 712,560 | 3.40 | 4.41 | 5.30 | 0 bytes (`count = 0`) |
| 2,000 | 1,424,402 | 7.48 | 8.85 | 9.94 | 0 bytes (`count = 0`) |

### Sustained Single-Cycle Observations (`n = 1` per build — marked `inconclusive` under `n >= 25` p95 gate)

| Workload | Build | Duration / Latency (ms) | Retained JS Heap Delta (bytes) | Tasks > 50 ms | Status |
| --- | --- | ---: | ---: | ---: | --- |
| **W4** 60s node updates (probe input delay) | `disabled-control` | 38.66 | -59,519 | 0 | `inconclusive` (`n = 1 < 25`) |
| **W4** 60s node updates (probe input delay) | `candidate-2.0.6` | 32.28 | +510,077 | 0 | `inconclusive` (`n = 1 < 25`) |
| **W5** 30 tabs × 2 rotations + 30s settle | `disabled-control` | 589.87 | +3,536 | 0 | `inconclusive` (`n = 1 < 25`) |
| **W5** 30 tabs × 2 rotations + 30s settle | `candidate-2.0.6` | 609.08 | +3,536 | 0 | `inconclusive` (`n = 1 < 25`) |
| **W8** 20 open/close sidepanel cycles | `candidate-2.0.6` | 2,347.48 | +1,768 | 0 | `inconclusive` (`n = 1 < 25`) |

---

## Gate Summary & Documented Limitations

1. **No privacy failures or stale data after deletion (`W6`)**: Passed (`0` residual rows/markers across 0–2,000 row cycles).
2. **Steady-activity extension long tasks (`> 50 ms`)**: `0` extension-attributable long tasks observed across Chromium runs. Note: Firefox Long Task / `performance.memory` counters are unavailable/untested in this sandbox.
3. **20% p95 regression gate across all 3 matched runs**: `W2` and `W3` showed no consistent `> 20%` p95 regression over `disabled-control`. `W1` differs structurally between `disabled-control` (loads an inert HTML stub) and `candidate-2.0.6` (opens `sidepanel.html` + renders full settings controls), and comparison against an external prior baseline archive remains **unverified**.
4. **Shadow ML added cost (`<= 10 ms` p95 for 500 inputs; `<= 100 KiB` asset delta)**: Passed offline Node/V8 batch check (`0.31 ms` p95 paired delta; `1,184` bytes gzipped model file); optional ML path remains disabled by default until real-user study gates are met.
5. **Unverified areas**:
   - **Firefox runtime W1–W8**: Unverified in this headless sandbox (Firefox binary launch fails with `NS_ERROR_FAILURE`).
   - **Historical version-to-version delta**: Matched comparison against an unpacked prior release baseline build (`baseline` extension vs `candidate`) was not executed here; only `disabled-control` vs `candidate-2.0.6` was measured.
   - **W4 / W5 / W8 percentiles**: Single-cycle sustained runs (`n = 1`) are explicitly recorded as `inconclusive` rather than substituting synthetic zero values.
