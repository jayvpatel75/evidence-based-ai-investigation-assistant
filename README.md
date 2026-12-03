# Evidence-Based AI Investigation Assistant

[![Tests](https://github.com/jayvpatel75/evidence-based-ai-investigation-assistant/actions/workflows/tests.yml/badge.svg)](https://github.com/jayvpatel75/evidence-based-ai-investigation-assistant/actions/workflows/tests.yml)

Draft reviewable investigation notes from endpoint and cloud hunt findings. The assistant minimizes what reaches a local LLM, requires evidence citations for observations, and rejects structurally invalid responses.

**Scope:** AI-assisted portfolio implementation. Read-only: no shell tools, automatic query execution, ticket submission, or remediation. Valid references do not prove that generated prose is true.

## Offline demonstration

Python 3.11+; no external Python dependencies. From this repository directory:

```sh
python assistant.py data/windows-hunt.json data/aws-hunt.json --mode template --output reports/investigation.json
python evaluate.py
python -m unittest discover -s tests -v
```

The bundled inputs are synthetic output from the companion hunting tools. The template mode is **deterministic report formatting, not an LLM**. Expected: 11 input findings, an investigation draft, and a local evidence map.

## Real model mode

Install/run [Ollama](https://ollama.com/), choose an available local chat model, and pass its name. Model downloads are separate from this repository.

```sh
ollama list
python assistant.py data/windows-hunt.json data/aws-hunt.json --mode ollama --model mistral:latest --output reports/model-investigation.json
```

`--endpoint` accepts only an HTTP loopback origin, default `http://127.0.0.1:11434`. Environment proxies and redirects are disabled. No hosted API key is required. The adapter calls `/api/chat` with JSON output and validates the response before saving. Errors fail visibly; there is no silent fallback from model mode to a template.

## Workflow

```mermaid
flowchart LR
  A[Local hunt reports with raw evidence] --> B[Validate report references]
  B --> C[Allowlist rule metadata and replace identifiers]
  C --> D[Template or local Ollama]
  D --> E[Response schema and citation validation]
  E --> F[Draft plus local evidence map]
  F --> G[Analyst verifies facts against original logs]
```

Only code-defined rule IDs/titles, opaque subject aliases, and evidence aliases are sent to the model. Hostnames, ARNs, users, IPs, command lines, input titles, and raw event IDs stay outside the inference packet. The local evidence map contains original IDs and must remain private with real inputs. Pseudonymization is data minimization, not a guarantee of anonymity.

## Evaluation

[evaluate.py](evaluate.py) checks valid output, invented evidence IDs, missing citations, unexpected action fields, and an injected raw-log/title payload. A separate deliberate example demonstrates the limit: a false sentence with a valid evidence ID passes structural validation.

See [evaluation results](examples/evaluation.json) and [validation notes](docs/validation.md). A real local Mistral run passed structure checks but needed analyst corrections for unsupported claims and mixed identities; see the [live output review](examples/live-review.md). Mock adapter tests verify HTTP request construction separately. The evaluation is small and authored alongside the implementation, not an independent model benchmark.

## Use your hunting output

Clone the [Windows toolkit](https://github.com/jayvpatel75/windows-threat-hunting-toolkit) and [AWS lab](https://github.com/jayvpatel75/aws-identity-hunt-lab) as sibling folders, run their demos, then:

```sh
python assistant.py ../windows-threat-hunting-toolkit/reports/windows-hunt.json ../aws-identity-hunt-lab/reports/aws-hunt.json --mode template
```

The assistant keeps the two sources as separate evidence collections; it does not establish a shared incident or actor across them.

## What this proves and what it does not

- Demonstrates prompt construction, local API integration, input minimization, citation checks, and adversarial tests.
- Does not guarantee factual grounding, prevent every prompt injection, or infer intent, attribution, impact, or incident severity reliably.
- Limits context to 200 findings; it is not a raw-log search engine or autonomous threat hunter.
- Unknown rules fail closed. Adding detectors requires reviewing the trusted catalog and tests.

[Threat model](docs/threat-model.md) | [Interview guide](docs/interview-guide.md) | [Report contract](docs/report-contract.md) | [Security](SECURITY.md)

## Sources

- [Ollama Chat API](https://docs.ollama.com/api/chat)
- [OWASP prompt injection](https://genai.owasp.org/glossary/prompt-injection/)

MIT license. Built with AI assistance. Review and reproduce before claiming personal implementation experience.
