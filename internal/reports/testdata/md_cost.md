# Report: cost

- Region: cn-gd
- Currency: CNY
- Window: 2026-12-01T00:00:00+08:00 to 2026-12-18T18:00:00+08:00 (Asia/Shanghai)
- Generated: 2026-12-18T18:00:00+08:00

## Totals

| Item | Amount |
|---|---|
| Rental | 453.00 CNY |
| Usage | 159.00 CNY |
| Credits | 10.00 CNY |
| Refunds | 5.00 CNY |
| Net | 597.00 CNY |

## By lease

| Lease | Model | Rental | Usage | Credits | Refunds | Net |
|---|---|---|---|---|---|---|
| ls_1 | DeepSeek-V4.1-Flash | 400.00 CNY | 100.00 CNY | 0.00 CNY | 0.00 CNY | 500.00 CNY |
| ls_2 | Qwen3-32B | 53.00 CNY | 59.00 CNY | 0.00 CNY | 0.00 CNY | 112.00 CNY |
| ls_3 | DeepSeek-V4.1-Flash | 0.00 CNY | 0.00 CNY | 10.00 CNY | 5.00 CNY | -15.00 CNY |

## Baseline comparison

- Source: official API price list (illustrative seed)
- As of: 2026-12-01
- Actual cost: 597.00 CNY
- Official API baseline: 0.08 CNY
- Difference (positive = below baseline): -596.92 CNY
- Below baseline: false

| Model | Input | Output | Cache read | Official API cost |
|---|---|---|---|---|
| DeepSeek-V4.1-Flash | 1200 | 800 | 200 | 0.07 CNY |
| Qwen3-32B | 400 | 300 | 0 | 0.01 CNY |
