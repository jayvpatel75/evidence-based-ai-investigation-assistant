# Validation

Local automated validation on Windows with Python 3.14.7, 2026-12-03:

- **18 automated tests passed**, including adapter request construction against a mock HTTP response.
- **6/6 deterministic guardrail checks passed**; the output is in `examples/evaluation.json`.
- Both companion reports feed a deterministic draft with **11 input findings**.
- Tests verify that raw commands, injected titles, IPs, usernames, hostnames, and raw event IDs do not enter the inference packet.
- Negative cases reject invented/missing citations, malformed list/text types, and unexpected tool-call fields.
- A deliberate false statement with a real reference is accepted, documenting the boundary between citation membership and semantic support.

## Actual model execution

The initial local `mistral:latest` run used JSON mode without a response schema. It returned unexpected fields and was rejected by validation. The adapter was then changed to send a constrained JSON schema with allowed evidence aliases. The second actual run passed structural validation in **83.53 seconds**. Its output is in `examples/live-validation.json`.

**Analyst review required revisions:** the generated summary inferred unsupported lateral movement and combined separate identities in one observation. The [review](../examples/live-review.md) records those specific errors. Structural acceptance does not mean an investigation report is approved. This actual model run is distinct from mock adapter testing and template mode.

Reproduce explicitly with an installed model:

```sh
python validate_live.py --model mistral:latest --output reports/live-validation.json
```

Even an accepted live draft is not a factual-accuracy benchmark. Review its claims, citations, uncertainty, and missing context. No production analyst time savings or model accuracy figures are claimed.

GitHub Actions runs offline tests on Python 3.11/3.14, Windows/Ubuntu; it does not download or run an LLM.
