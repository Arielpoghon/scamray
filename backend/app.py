"""ScamRay — FastAPI application.

One service: static single-file frontend + JSON API. Security headers,
per-IP rate limiting and strict input caps are enforced in-process.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

try:  # package context: uvicorn backend.app:app
    from .engine import MAX_MESSAGE_CHARS, analyze
    from .llm import analyze_with_ai, llm_available
    from .quizbank import check_answer, start_quiz
except ImportError:  # direct context: python app.py / tests
    from engine import MAX_MESSAGE_CHARS, analyze
    from llm import analyze_with_ai, llm_available
    from quizbank import check_answer, start_quiz

app = FastAPI(title="ScamRay", version="1.0.0",
              description="X-ray for scam messages — the engine decides, the AI explains.")

FRONTEND = Path(__file__).resolve().parent.parent / "frontend" / "index.html"

RATE_LIMIT = 30          # requests
RATE_WINDOW_S = 60       # per IP
_hits: dict[str, list[float]] = {}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
    ),
}


@app.middleware("http")
async def security_and_rate_limit(request: Request, call_next):
    ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    recent = [t for t in _hits.get(ip, []) if now - t < RATE_WINDOW_S]
    if len(recent) >= RATE_LIMIT:
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many requests. ScamRay is a demo — slow down a little."},
            headers={**SECURITY_HEADERS, "Retry-After": str(RATE_WINDOW_S)},
        )
    recent.append(now)
    _hits[ip] = recent
    response: Response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers[k] = v
    return response


# --------------------------------------------------------------------- models


class AnalyzeRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=MAX_MESSAGE_CHARS,
                         description="The message to X-ray")
    claimed_sender: Optional[str] = Field(None, max_length=64,
                                          description="Who the message claims to be from")


class QuizAnswerRequest(BaseModel):
    qid: str = Field(..., min_length=1, max_length=64)
    answer: str = Field(..., pattern="^(scam|legit)$")


# ---------------------------------------------------------------------- routes


@app.get("/")
async def index():
    return FileResponse(FRONTEND, media_type="text/html")


@app.get("/api/health")
async def health():
    return {"status": "ok", "llm": "live" if llm_available() else "offline", "version": "1.0.0"}


@app.post("/api/analyze")
async def api_analyze(req: AnalyzeRequest):
    started = time.perf_counter()
    result = analyze_with_ai(req.message, req.claimed_sender)
    result["timing_ms"] = round((time.perf_counter() - started) * 1000)
    return result


@app.get("/api/quiz/start")
async def api_quiz_start():
    return start_quiz()


@app.post("/api/quiz/answer")
async def api_quiz_answer(req: QuizAnswerRequest):
    reveal = check_answer(req.qid, req.answer)
    if reveal is None:
        raise HTTPException(status_code=404, detail="Unknown question id.")
    return reveal
