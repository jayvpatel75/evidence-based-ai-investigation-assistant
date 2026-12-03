# Five-minute demonstration

1. Show the two input reports and identify the difference between evidence and a hunt hypothesis.
2. Run template mode and explain that it is not AI inference.
3. Run model mode if a local model is available; inspect the model name and review-required marker.
4. Open the evidence map and trace E0001 back to the original event.
5. Run evaluate.py and demonstrate invented citations being rejected.
6. Show the semantic-hallucination limitation: an existing citation does not prove the sentence is true.

## Questions to practice
- Why not send all logs? Minimize sensitive identifiers, token cost, and attacker-controlled text; trade off investigation context.
- Does this solve prompt injection? No; it removes raw attacker-controlled fields from this particular workflow and restricts actions.
- Is the assistant detecting attacks? The hunting engines detect defined patterns; the assistant drafts notes about those results.
- Why preserve deterministic mode? Reproducible demos without a model, with explicit labeling rather than overstating AI use.
- Why local inference? Demonstrates model/API integration without requiring a hosted service; local system trust still matters.
- What did you measure? Structural/citation behavior and input exclusion, not enterprise analyst productivity or universal factual accuracy.

Resume wording: Implemented a local-LLM investigation drafting adapter with allowlisted detection metadata, opaque evidence aliases, schema/citation checks, and adversarial evaluation; retained analyst review for semantic correctness.
