# Report: anomalies

- Region: cn-gd
- Currency: CNY
- Window: 2026-12-01T00:00:00+08:00 to 2026-12-18T18:00:00+08:00 (Asia/Shanghai)
- Generated: 2026-12-18T18:00:00+08:00

## Summary

- Anomalies: 5

## Items

| # | Type | Severity | Lease | Detail | Source |
|---|---|---|---|---|---|
| 1 | duplicate_charge | warning | ls_1 | kind=usage amount=5.00 CNY window=2026-12-17T10:00:00+08:00 count=2 | ledger:cn-gd:21..22 |
| 2 | failed_approval | info |  | confirmation=cf_2 kind=renew status=expired agent=ag_2 | confirmation:cf_2 |
| 3 | performance_drop | warning | ls_2 | reasons=uptime_below_target uptime=0.8000 target=0.99 samples=5 | metric:sla:ls_2:2026-11-30T16:00:00Z:2026-12-18T10:00:00Z |
| 4 | performance_drop | warning | ls_3 | reasons=sla_breached uptime=n/a target=0.99 samples=0 | metric:sla:ls_3:2026-11-30T16:00:00Z:2026-12-18T10:00:00Z |
| 5 | unusual_key_usage | info | ls_1 | active_keys=3 | metric:endpoint_keys:ls_1:2026-11-30T16:00:00Z:2026-12-18T10:00:00Z |
