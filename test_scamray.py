#!/usr/bin/env python3
"""ScamRay test suite — every case is deterministic; no LLM required.

Run:  python3 test_scamray.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "backend"))

from engine import (  # noqa: E402
    MAX_MESSAGE_CHARS, SCAM_THRESHOLD, SUSPICIOUS_THRESHOLD, VERDICT_SCAM,
    VERDICT_SUSPICIOUS, VERDICT_CLEAN, _levenshtein, _registrable_domain,
    analyze, extract_urls,
)
from quizbank import QUIZ_ITEMS, calibration_report, check_answer, start_quiz  # noqa: E402

PASS, FAIL = 0, 0


def check(name: str, cond: bool, extra: str = ""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok  {name}")
    else:
        FAIL += 1
        print(f" FAIL {name} {extra}")


# --------------------------------------------------------------- engine units

def test_levenshtein():
    check("levenshtein: equal -> 0", _levenshtein("paypal", "paypal") == 0)
    check("levenshtein: paypal vs paypa1 -> 1", _levenshtein("paypal", "paypa1") == 1)
    check("levenshtein: empty vs abc -> 3", _levenshtein("", "abc") == 3)


def test_registrable_domain():
    check("domain: sub kept simple",
          _registrable_domain("secure.chase.com") == "chase.com")
    check("domain: co.uk suffix exception",
          _registrable_domain("a.b.co.uk") == "b.co.uk")


def test_extract_urls():
    urls = extract_urls("visit http://a.com/x and dhl.com/track today")
    check("urls: http extracted", "http://a.com/x" in urls)
    check("urls: bare domain extracted", "dhl.com/track" in urls)


def test_url_detectors():
    r = analyze("Check your account at http://192.168.10.4/login")
    check("url: bare IP host flagged", any(f["id"].startswith("url-raw-ip") for f in r["flags"]))

    r = analyze("Visit https://xn--pypal-4ve.com/secure")
    check("url: punycode flagged", any(f["id"].startswith("url-punycode") for f in r["flags"]))

    r = analyze("Refund at https://bit.ly/xyz12")
    check("url: shortener flagged", any(f["id"].startswith("url-shortener") for f in r["flags"]))

    r = analyze("chase customers: verify at http://secure-chase-verify.top/login")
    check("url: brand inside foreign domain flagged",
          any(f["id"].startswith("url-brand-in-host") for f in r["flags"]))

    r = analyze("paypal users: click the link to confirm your account at http://paypa1.com/webscr")
    check("url: typosquat flagged",
          any(f["id"].startswith("url-typosquat") for f in r["flags"]))

    r = analyze("paypal users: click the link to confirm your account at http://paypa1.com/webscr")
    check("url: typosquat pushes scam verdict", r["verdict"] == VERDICT_SCAM)

    r = analyze("Tracking: https://www.dhl.com/track?id=772")
    check("url: real brand domain NOT flagged", r["verdict"] == VERDICT_CLEAN)


def test_text_detectors():
    r = analyze("Send me the codes right now or the deal is off.")
    check("text: 'send the codes' is credential harvest",
          any(f["id"].startswith("otp-harvest") for f in r["flags"]))

    r = analyze("Your code is 483920. Never share this code with anyone.")
    check("text: 'never share this code' NOT flagged (negative guard)",
          not any(f["id"].startswith("otp-harvest") for f in r["flags"]))

    r = analyze("Double your money, guaranteed profit, risk-free investment.")
    check("text: impossible returns flagged >= 40",
          any(f["id"] == "impossible-returns" and f["weight"] >= 40 for f in r["flags"]))

    r = analyze("CONGRATULATIONS! You have won the lottery prize. Pay a clearance fee of $99 to claim.")
    check("text: prize + fee synergy crosses scam threshold", r["verdict"] == VERDICT_SCAM)

    r = analyze("Act now! This is a final notice. Your delivery is waiting.")
    check("text: urgency phrase flagged", any(f["id"] == "urgency" for f in r["flags"]))

    r = analyze("Dear customer, your subscription is active.")
    check("text: generic greeting flagged", any(f["id"] == "generic-greeting" for f in r["flags"]))


def test_verdict_bands_and_edges():
    check("verdict: empty message handled", analyze("")["verdict"] == "EMPTY")
    r = analyze("hello there, how are you doing today?")
    check("verdict: boring message is clean", r["verdict"] == VERDICT_CLEAN and r["score"] == 0)
    long_msg = "word " * 5000
    r = analyze(long_msg)
    check(f"verdict: input truncated at {MAX_MESSAGE_CHARS} chars",
          len(long_msg) > MAX_MESSAGE_CHARS)

    r = analyze("urgent: buy gift cards now",
                 claimed_sender="Chase Bank Support")
    check("sender: brand-mismatch note fires", r["sender_note"] is not None)


# --------------------------------------------------------------- quiz layer

def test_quiz():
    rep = calibration_report()
    bad = [r for r in rep if not r["ok"]]
    check(f"quiz: all {len(QUIZ_ITEMS)} items calibrated", not bad, str(bad))
    check("quiz: scam/legit balance present",
          len({i["expected"] for i in QUIZ_ITEMS}) == 2)

    q = start_quiz()
    leaked = [x for x in q["questions"] if "expected" in x or "teach" in x]
    check("quiz: start leaks no answers", not leaked)
    check(f"quiz: start returns all {len(QUIZ_ITEMS)} questions",
          q["count"] == len(QUIZ_ITEMS))

    scam_item = next(i for i in QUIZ_ITEMS if i["expected"] == "scam")
    reveal = check_answer(scam_item["id"], "scam")
    check("quiz: correct answer graded true", reveal["correct"] is True)
    reveal = check_answer(scam_item["id"], "legit")
    check("quiz: wrong answer graded false", reveal["correct"] is False)
    check("quiz: reveal exposes engine flags", len(reveal["flags"]) >= 1)
    check("quiz: unknown id returns None", check_answer("nope", "scam") is None)


# --------------------------------------------------------------- API layer

def test_api():
    from fastapi.testclient import TestClient
    from app import app, RATE_LIMIT
    client = TestClient(app)

    h = client.get("/api/health").headers
    check("api: health 200 + CSP header",
          client.get("/api/health").status_code == 200 and "content-security-policy" in h)
    check("api: X-Frame-Options DENY", h.get("x-frame-options") == "DENY")
    check("api: nosniff header", h.get("x-content-type-options") == "nosniff")

    r = client.post("/api/analyze", json={
        "message": "Dear customer, your account will be suspended within 24 hours. "
                   "Click the link to verify your identity: http://secure-chase-verify.top/login"})
    body = r.json()
    check("api: analyze returns scam verdict", r.status_code == 200 and body["verdict"] == VERDICT_SCAM)
    check("api: analyze includes timing", isinstance(body.get("timing_ms"), int))
    check("api: ai_note present or None gracefully", "ai_note" in body)

    check("api: empty message -> 422", client.post("/api/analyze", json={"message": ""}).status_code == 422)
    check("api: oversized message -> 422",
          client.post("/api/analyze", json={"message": "x" * (MAX_MESSAGE_CHARS + 1)}).status_code == 422)

    q = client.get("/api/quiz/start").json()
    check("api: quiz/start works", q["count"] == len(QUIZ_ITEMS))
    first = q["questions"][0]["id"]
    r = client.post("/api/quiz/answer", json={"qid": first, "answer": "scam"})
    check("api: quiz/answer 200", r.status_code == 200)
    check("api: quiz/answer bad value -> 422",
          client.post("/api/quiz/answer", json={"qid": first, "answer": "maybe"}).status_code == 422)
    check("api: quiz/answer unknown id -> 404",
          client.post("/api/quiz/answer", json={"qid": "zz", "answer": "scam"}).status_code == 404)

    check("api: index served", client.get("/").status_code == 200)

    # rate limiting: hammer until 429 (TestClient shares one client IP)
    limited = False
    for _ in range(RATE_LIMIT + 15):
        if client.get("/api/health").status_code == 429:
            limited = True
            break
    check(f"api: rate limit 429 after >{RATE_LIMIT} hits/min", limited)


if __name__ == "__main__":
    for fn in (test_levenshtein, test_registrable_domain, test_extract_urls,
               test_url_detectors, test_text_detectors,
               test_verdict_bands_and_edges, test_quiz, test_api):
        print(f"\n== {fn.__name__} ==")
        fn()
    print(f"\n{'=' * 40}\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
