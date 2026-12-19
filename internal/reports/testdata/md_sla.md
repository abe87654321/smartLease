# Report: sla

- Region: cn-gd
- Currency: CNY
- Window: 2026-12-01T00:00:00+08:00 to 2026-12-18T18:00:00+08:00 (Asia/Shanghai)
- Generated: 2026-12-18T18:00:00+08:00

## Overall

- Samples: 17
- Platform samples: 15
- Client samples: 2
- Uptime (platform probes): 0.9333
- Uptime target: 0.99
- Breaches: 2
- Degraded leases: 0

## By lease

| Lease | SLA status | Target uptime | Platform samples | Platform uptime | Platform RTT p95 ms | Client samples | Client uptime | Client RTT p95 ms | Breach | Degraded |
|---|---|---|---|---|---|---|---|---|---|---|
| ls_1 | ok | 0.99 | 10 | 1.0000 | 19 | 2 | 0.5000 | 25 | false | false |
| ls_2 | ok | 0.99 | 5 | 0.8000 | 23 | 0 | n/a | n/a | true | false |
| ls_3 | breached | 0.99 | 0 | n/a | n/a | 0 | n/a | n/a | true | false |

## Breaches

| Lease | Target uptime | Observed uptime | Samples |
|---|---|---|---|
| ls_2 | 0.99 | 0.8000 | 5 |
| ls_3 | 0.99 | n/a | 0 |

## Credits

- Total: 10.00 CNY
- Entries: 1

| Charge | Lease | Amount | Source |
|---|---|---|---|
| ch_credit_1 | ls_3 | 10.00 CNY | ledger:cn-gd:13 |
