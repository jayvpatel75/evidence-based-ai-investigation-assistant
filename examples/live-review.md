# Analyst review of the actual local model run

Model: `mistral:latest`; synthetic run on 2026-12-03. Response time: 83.53 seconds. See [raw structured result](live-validation.json).

**Structural checks passed. Analyst verdict: revise before use.** This is not an approved investigation report.

1. The executive summary says potential lateral movement was detected across Windows and AWS. The input contains independent lab cases and no evidence of lateral movement or a cross-domain link. Replace with: "Separate Windows process and AWS identity hunt leads require investigation; available metadata does not establish compromise."
2. One observation associates access-key creation and failed console authentication with subject-2. The failures belong to a different acting identity (subject-3). Separate them into distinct observations and retain their original finding references.
3. Some grouped citations are valid IDs but do not match the associated prose precisely. The first observation duplicates E0001, which is redundant. Citation membership alone does not establish evidentiary support.
4. Permission changes do not establish privilege escalation without policy/authorization context. Reframe these as changes requiring review rather than a confirmed escalation.

## What this demonstrates

The constrained response schema improved format compliance after the first attempt failed. It did not solve factual correctness or entity confusion. The read-only workflow retains original evidence mapping and human review precisely because these errors remain possible. There is no production accuracy or analyst-productivity claim.

The deterministic template remains a reproducible way to list the original detector findings while preserving their distinct subject aliases. Any AI-authored narrative must be checked against those findings and original events before use.
