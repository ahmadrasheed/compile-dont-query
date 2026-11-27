# Deviations from prereg_v1.json


## Deviation 1 — 2026-11-14T22:01:34Z (before any judging)
- Judge: `openai/gpt-5.5` -> `openai/gpt-5-mini` (reasoning effort low); reason: budget.
- H1 unchanged: ours and 6b judged on all 240 alerts.
- Secondary methods (F5_raw, F5_decoded, 6b_fast, 6a_fast, 8a, 8b) judged on a deterministic 80-alert subset (contains the calibration subset).
- Operator register: ours and 6b on the stability subset (60 alerts).
- Details and subset ids: `deviation_1.json` (SHA-256 `4038f063bf2822715a4038f5911d2437281821c95ee53808a97936be5e1802b7`).

## Clarification — 2026-11-15T08:45:49Z
- Clarification (recorded before the first verdict): openai/gpt-5-mini is a reasoning model; the request sends temperature 0 as pre-registered, but the provider may apply its default sampling for this model family. Responses are requested as JSON objects.
