# B5-08 private-run smoke report (owner-approved path B)

Date: 2026-12-23 (UTC). Owner ruling (docs/DECISIONS.md, 2026-12-23): the
standard path A (two competing providers serving the same recipe on the live
deployment) cannot be set up now; it must not block development and is
deferred to actual service operation. Proceed with path B: single-provider
smoke validation on the currently available endpoints, then release the
B5-08 development blocker.

## Available endpoints

| Endpoint | Server | Model id | `/health` |
| --- | --- | --- | --- |
| `http://192.168.3.111:8000` | vLLM (OpenAI-compatible) | `qwen3.8-27b` | 200 |
| `http://192.168.3.117:18080` | llama.cpp (OpenAI-compatible) | `Qwythos9B` | 200 |

Both endpoints reject/ignore different model ids differently: the vLLM
endpoint returns 404 for an unknown `model` value, so requests must use the
exact ids above. Both stream SSE with `reasoning`/`reasoning_content` deltas;
the smoke harness counts those deltas for first-token timing and output size.

## Method

One smoke round per endpoint and request type, using the platform's standard
`perf.RequestType` sizes/timeouts and `prober.BuildPrompt` prompt generator
(32-byte seed + fixed round). Streaming `/v1/chat/completions` with
`stream_options.include_usage=true`, temperature 0, measured on the host clock.
This is a direct endpoint smoke test (path B): it does not use platform pool
deployments/boards because the current catalog has only `DeepSeek-V4.1-Flash`
and `Qwen3-32B`, and neither backend has a second provider serving the same
recipe.

## Results

| Model | Request | Outcome | HTTP | TTFT ms | Total ms | Tokens in | Tokens out | Output chars |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `qwen3.8-27b` | `chat` (1000 in / 300 out target) | ok | 200 | 385 | 1593 | 780 | 300 | 1475 |
| `qwen3.8-27b` | `coding` (10000 / 1000 target) | ok | 200 | 2048 | 5417 | 7291 | 1000 | 5240 |
| `qwen3.8-27b` | `long_doc` (30000 / 500 target) | ok | 200 | 6070 | 8135 | 21797 | 500 | 2451 |
| `Qwythos9B` | `chat` | ok | 200 | 4450 | 10365 | 768 | 300 | 1403 |
| `Qwythos9B` | `coding` | ok | 200 | 16308 | 32356 | 7279 | 1000 | 2730 |
| `Qwythos9B` | `long_doc` | short_output | 200 | 46738 | 50631 | 21785 | 180 | 838 |

Observations:

- Both endpoints are reachable and stream OpenAI-compatible responses.
- The vLLM `qwen3.8-27b` endpoint answered all three request types with
  `finish_reason=length` and complete usage; its fast-path TTFT ranged from
  0.39 s (chat) to 6.07 s (long_doc) on this sample.
- The llama.cpp `Qwythos9B` endpoint is slower on these requests and returned
  a short `long_doc` output (`finish_reason=stop`, 180 tokens rather than the
  500-token target), which the platform prober classifies as `short_output`.
- `tokens_in` for the generated prompts is 78–84% of the nominal char/4 target
  because the snapshot's tokenizer differs from the estimate; within the
  prober's 10% check only if the served tokenizer aligns with the estimate, so
  the platform board should tune prompt size or accept the warning for these
  non-catalog models.

## Limitations and deferred work

Path B is **not** a two-provider competition run. Each model has one provider,
so it cannot validate the 5% tie-gap, 99% success gate or 15-minute leader
hold, and it does not produce populated platform `perf_samples`/board rows.
Those checks (path A) are deferred to actual service operation when at least
two competing providers serve the same recipe.

The platform's illustrative settings stay at v2026-12-1
(`MinGap = 5%`, `MaxFailureRate = 1%` / 99% success, `LeaderHold = 15 min`)
until real-service data is reviewed. The owner decision releases the B5-08
development hold; B5-09 and downstream tasks are unblocked.
