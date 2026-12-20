# Report: summary

- Region: cn-gd
- Currency: CNY
- Window: 2026-12-01T00:00:00+08:00 to 2026-12-18T18:00:00+08:00 (Asia/Shanghai)
- Generated: 2026-12-18T18:00:00+08:00

## Overview

- Active leases: 2 (expiring: 1)
- Month-to-date net: 597.00 CNY (rental 453.00 CNY + usage 159.00 CNY - credits 10.00 CNY - refunds 5.00 CNY)
- Cost per 1k output tokens: 547.272727 CNY
- SLA uptime: 0.9333 (target 0.99, samples 15, breaches 2, degraded 0)
- Anomalies: 5

## Performance by model

| Model | Leases | Decode tok/s | TTFT ms | Benchmark |
|---|---|---|---|---|
| DeepSeek-V4.1-Flash | 1 | 52 | 1500 | bm-2026-12-dgxspark-dsv41f-fp8 |
| Qwen3-32B | 1 | 78 | 600 | bm-2026-12-dgxspark-qwen3-32b-fp8 |

## Cost breakdown

| Item | Amount |
|---|---|
| Rental | 453.00 CNY |
| Usage | 159.00 CNY |
| Credits | 10.00 CNY |
| Refunds | 5.00 CNY |
| Net | 597.00 CNY |

## SLA

- Platform samples: 15
- Uptime: 0.9333
- Uptime target: 0.99
- Breached leases: 2
- Degraded leases: 0

## Suggestions

- renewal_expiring: 1 lease(s) are expiring in the selected window.
- sla_breach_recorded: 2 lease(s) are in breach and 0 are degraded for the selected window.
- anomalies_detected: 5 anomaly item(s) were detected in the selected window.
