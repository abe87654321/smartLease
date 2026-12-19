# Report: usage

- Region: cn-gd
- Currency: CNY
- Window: 2026-12-01T00:00:00+08:00 to 2026-12-18T18:00:00+08:00 (Asia/Shanghai)
- Generated: 2026-12-18T18:00:00+08:00

## Token totals

| Metric | Count |
|---|---|
| Input tokens | 1600 |
| Output tokens | 1100 |
| Cache-read tokens | 200 |
| Batches | 4 |
| Pending batches | 1 |

## By lease

| Lease | Model | Input | Output | Cache read | Batches | Pending |
|---|---|---|---|---|---|---|
| ls_1 | DeepSeek-V4.1-Flash | 1200 | 800 | 200 | 3 | 1 |
| ls_2 | Qwen3-32B | 400 | 300 | 0 | 1 | 0 |

## Time-of-use split

| Multiplier | Input | Output | Cache read |
|---|---|---|---|
| 0.6 | 1100 | 700 | 200 |
| 0.95 | 400 | 300 | 0 |
| 1 | 100 | 100 | 0 |
