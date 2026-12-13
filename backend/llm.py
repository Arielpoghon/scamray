"""ScamRay LLM enrichment layer.

The engine decides the verdict; the LLM is only a teacher: it re-explains
the engine's own findings in warm, plain language. It can never invent
flags, scores or verdicts. If the z-ai CLI is absent (deployed hosts),
everything gracefully falls back to the deterministic summary.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile

try:  # package context
    from .engine import analyze
except ImportError:  # direct context
    from engine import analyze

LLM_TIMEOUT_S = 30

SYSTEM_PROMPT = (
    "You are the education layer of ScamRay, a scam-message analyzer. You will "
    "receive the verdict, risk score and red flags that a deterministic engine "
    "found in a message. Write 3-4 sentences, warm teacher tone, plain English "
    "(a worried grandparent must understand it). Rules: never invent new red "
    "flags or change the verdict or score; only rephrase and explain the listed "
    "flags; end with one concrete next step. No greetings, no markdown."
)


def llm_available() -> bool:
    """True when the z-ai chat CLI exists on this host."""
    return shutil.which("z-ai") is not None


def _build_prompt(result: dict) -> str:
    lines = [f"Verdict: {result['verdict']} (score {result['score']}/100)"]
    for i, f in enumerate(result["flags"], 1):
        lines.append(f"{i}. {f['title']} — evidence: \"{f['evidence']}\"")
    if not result["flags"]:
        lines.append("(no red flags found)")
    return "\n".join(lines)


def enrich(result: dict) -> str | None:
    """Return an LLM explanation of the engine's findings, or None.

    None means 'use the deterministic summary' — the caller never depends
    on this succeeding.
    """
    if not llm_available():
        return None
    out_path = ""
    try:
        with tempfile.NamedTemporaryFile(
                suffix=".json", prefix="scamray-llm-", delete=False) as tf:
            out_path = tf.name
        proc = subprocess.run(
            ["z-ai", "chat", "--prompt", _build_prompt(result),
             "--system", SYSTEM_PROMPT, "--output", out_path],
            capture_output=True, text=True, timeout=LLM_TIMEOUT_S,
        )
        if proc.returncode != 0:
            return None
        with open(out_path, encoding="utf-8") as fh:
            data = json.load(fh)
        text = (data.get("choices") or [{}])[0].get("message", {}).get("content", "")
        text = text.strip()
        return text or None
    except (subprocess.TimeoutExpired, OSError, ValueError, json.JSONDecodeError):
        return None
    finally:
        if out_path:
            try:
                os.unlink(out_path)
            except OSError:
                pass


def analyze_with_ai(message: str, claimed_sender: str | None = None) -> dict:
    """Deterministic analysis plus optional AI explanation."""
    result = analyze(message, claimed_sender)
    result["ai_note"] = enrich(result)
    return result
