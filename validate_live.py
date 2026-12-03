"""Explicit optional real-model smoke test. Saves provenance, not a factual-accuracy score."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import time

from assistant import prepare, ollama_draft, validate_response, render


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--output", type=Path, default=Path("reports/live-validation.json"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    reports = [json.loads((root / "data" / name).read_text()) for name in ("windows-hunt.json", "aws-hunt.json")]
    packet, _ = prepare(reports)
    start = time.monotonic()
    result = {"run_at_utc": datetime.now(timezone.utc).isoformat(), "model": args.model,
              "input": "bundled synthetic Windows and AWS demo reports", "input_findings": len(packet["findings"]),
              "inference_type": "actual local Ollama API call", "semantic_accuracy_measured": False}
    try:
        draft = ollama_draft(packet, args.model)
        validate_response(draft, packet)
        result.update(status="accepted", structural_validation_passed=True, analyst_review_status="pending", draft=draft)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        result.update(status="rejected", structural_validation_passed=False, reason=str(exc))
    result["elapsed_seconds"] = round(time.monotonic() - start, 2)
    result["limitations"] = ["One synthetic smoke test is not a model quality benchmark.", "Existing references do not establish factual support; analyst review is required."]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if result["status"] == "accepted":
        args.output.with_suffix(".md").write_text(render(result["draft"], "ollama"), encoding="utf-8")
    print(f"Live {args.model} run {result['status']} in {result['elapsed_seconds']}s -> {args.output}")
    return 0 if result["status"] == "accepted" else 1


if __name__ == "__main__":
    raise SystemExit(main())
