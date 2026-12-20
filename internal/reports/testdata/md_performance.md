# Report: performance

- Region: cn-gd
- Currency: CNY
- Window: 2026-12-01T00:00:00+08:00 to 2026-12-18T18:00:00+08:00 (Asia/Shanghai)
- Generated: 2026-12-18T18:00:00+08:00

## By lease

| Lease | Model | Benchmark | Decode tok/s | TTFT ms | Input | Output | Cache read | Batches | Cost /1k out tokens | Probe samples | Probe errors | Probe RTT p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ls_1 | DeepSeek-V4.1-Flash | bm-2026-12-dgxspark-dsv41f-fp8 | 52 | 1500 | 1200 | 800 | 200 | 3 | 625.00 CNY | 12 | 1 | 25 |
| ls_2 | Qwen3-32B | bm-2026-12-dgxspark-qwen3-32b-fp8 | 78 | 600 | 400 | 300 | 0 | 1 | 373.333333 CNY | 5 | 1 | 23 |

## By model

| Model | Leases | Input | Output | Cache read | Batches |
|---|---|---|---|---|---|
| DeepSeek-V4.1-Flash | 1 | 1200 | 800 | 200 | 3 |
| Qwen3-32B | 1 | 400 | 300 | 0 | 1 |

## Totals

| Metric | Value |
|---|---|
| Input tokens | 1600 |
| Output tokens | 1100 |
| Cache-read tokens | 200 |
| Batches | 4 |
| Probe samples | 17 |
| Probe errors | 2 |
