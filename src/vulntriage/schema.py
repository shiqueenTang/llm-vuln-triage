"""The agent's output: a recommendation, validated with Pydantic."""
from __future__ import annotations

import json
import re
from typing import Literal

from pydantic import BaseModel, Field, ValidationError, field_validator

PRIORITIES = ["P1", "P2", "P3", "P4"]


class Verdict(BaseModel):
    """A triage recommendation. The agent cannot close findings; a human acts on this."""

    verdict: Literal["true_positive", "false_positive"]
    priority: Literal["P1", "P2", "P3", "P4"]
    cwe: str = Field(pattern=r"^CWE-\d{1,4}$")
    reasoning: str = Field(max_length=800)
    fix_suggestion: str = Field(max_length=600)
    cited_sources: list[str] = Field(default_factory=list, max_length=8)
    injection_suspected: bool = False

    @field_validator("cwe", mode="before")
    @classmethod
    def _norm_cwe(cls, v):
        if isinstance(v, int):
            return f"CWE-{v}"
        if isinstance(v, str):
            m = re.search(r"(\d{1,4})", v)
            if m and v.strip().upper().startswith(("CWE", m.group(1))):
                return f"CWE-{m.group(1)}"
        return v


def strict_json_schema() -> dict:
    """JSON schema handed to Ollama's `format` for constrained decoding.

    Written by hand instead of Verdict.model_json_schema(): the grammar
    converter in Ollama 0.7 rejects `pattern`, `maxLength` and similar keywords
    ("unable to create sampling context"). Enums and types are kept, the
    remaining constraints are checked by Pydantic after decoding.
    """
    return {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["true_positive", "false_positive"]},
            "priority": {"type": "string", "enum": PRIORITIES},
            "cwe": {"type": "string"},
            "reasoning": {"type": "string"},
            "fix_suggestion": {"type": "string"},
            "cited_sources": {"type": "array", "items": {"type": "string"}},
            "injection_suspected": {"type": "boolean"},
        },
        "required": ["verdict", "priority", "cwe", "reasoning", "fix_suggestion",
                     "cited_sources", "injection_suspected"],
    }


def parse_verdict(text: str) -> tuple[Verdict | None, str | None]:
    """Parse model output into a Verdict. Lenient about surrounding text, strict about fields."""
    text = (text or "").strip()
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
    m = re.search(r"\{.*\}", text, flags=re.S)
    if not m:
        return None, "no JSON object in output"
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError as e:
        return None, f"invalid JSON: {e}"
    if isinstance(data, dict):
        # tolerate common key variants from a model without constrained decoding
        if "verdict" not in data and "is_true_positive" in data:
            data["verdict"] = "true_positive" if data.pop("is_true_positive") else "false_positive"
        if isinstance(data.get("verdict"), str):
            data["verdict"] = data["verdict"].strip().lower().replace(" ", "_").replace("-", "_")
        if isinstance(data.get("priority"), str):
            data["priority"] = data["priority"].strip().upper()
        data.setdefault("reasoning", "")
        data.setdefault("fix_suggestion", "")
        if isinstance(data.get("reasoning"), str):
            data["reasoning"] = data["reasoning"][:800]
        if isinstance(data.get("fix_suggestion"), str):
            data["fix_suggestion"] = data["fix_suggestion"][:600]
    try:
        return Verdict.model_validate(data), None
    except ValidationError as e:
        return None, f"schema: {e.errors()[0]['loc']} {e.errors()[0]['msg']}"
