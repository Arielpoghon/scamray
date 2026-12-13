"""ScamRay quiz bank — authored training examples.

Every item is calibrated against the engine: scam items must trigger
SCAM LIKELY and legit items must stay below the suspicious threshold.
The calibration test in test_scamray.py enforces this forever.
"""
from __future__ import annotations

import random
from typing import Optional

try:  # package context
    from .engine import analyze, VERDICT_SCAM, SCAM_THRESHOLD, SUSPICIOUS_THRESHOLD
except ImportError:  # direct context
    from engine import analyze, VERDICT_SCAM, SCAM_THRESHOLD, SUSPICIOUS_THRESHOLD


def _item(qid: str, sender: Optional[str], text: str, expected: str, teach: str) -> dict:
    return {
        "id": qid,
        "claimed_sender": sender,
        "text": text,
        "expected": expected,   # "scam" | "legit"
        "teach": teach,          # one-line insight revealed after answering
    }


QUIZ_ITEMS = [
    # ---------------- SCAMS ----------------
    _item(
        "q-bank-phish", "security@chase-alerts.com",
        "Dear customer, we detected an unauthorized login attempt on your account. "
        "Account will be suspended within 24 hours. Click the link below to verify "
        "your identity: http://secure-chase-verify.top/login",
        "scam",
        "The link is the tell: 'chase' sits inside a random .top domain — only "
        "chase.com is Chase. Urgency plus a verify-link is the phishing formula."),
    _item(
        "q-boss-giftcard", "+254 700 000 111",
        "Hi, this is your director. I am in a meeting and cannot talk. I need you to "
        "buy 5 Apple gift cards $100 each and send me the codes immediately. Keep "
        "this between us.",
        "scam",
        "Gift-card codes are cash you can never get back, and 'I'm in a meeting, "
        "keep this secret' is how CEO-fraud isolates you. Call the real person on "
        "a known number."),
    _item(
        "q-crypto-double", "invest_team",
        "Send 0.05 bitcoin today and we double your money in 24 hours. Guaranteed "
        "profit, risk-free investment. Join our telegram: +254 712 345 678",
        "scam",
        "'Double your money' is mathematically impossible — no real investment "
        "guarantees returns. Moving you to Telegram removes the safety of any "
        "official channel."),
    _item(
        "q-lottery-fee", "claims@intlotto.org",
        "CONGRATULATIONS! You have won the international lottery prize of $850,000. "
        "To claim your winnings pay a clearance fee of $120 via western union "
        "within 48 hours.",
        "scam",
        "You cannot win a lottery you never entered, and real prizes never charge "
        "fees. The fee IS the scam — that is all they want."),
    _item(
        "q-mpesa-otp", "M-PESA",
        "M-Pesa: You have received KSh 45,000. To complete the transaction, reply "
        "with the M-Pesa PIN sent to you. If you do not reply within 1 hour the "
        "money will be reversed and your account suspended.",
        "scam",
        "Safaricom never asks you to reply with a PIN. Fake 'money incoming' "
        "messages create urgency so you hand over the one thing that protects "
        "your account."),
    _item(
        "q-job-mule", "hr@quickcashcareers.xyz",
        "Get paid $500/day working from home, no experience needed! We need you to "
        "receive payments from our clients and forward them via bitcoin wallet. "
        "Start immediately.",
        "scam",
        "A 'job' where money passes through YOUR account is money-mule recruitment "
        "— you would be laundering criminal funds and take the legal fall."),
    _item(
        "q-refund-portal", "noreply@amazon-services.net",
        "Dear customer, your refund of $249.00 is ready. Confirm your details within "
        "24 hours or your account will be suspended: bit.ly/amz-refund",
        "scam",
        "Refunds arrive automatically — nobody needs you to 'confirm details' on a "
        "shortened link. That bit.ly hides a credential-harvesting page."),

    # ---------------- LEGIT ----------------
    _item(
        "q-legit-otp", "Bank of America",
        "Your Bank of America verification code is 483920. Never share this code "
        "with anyone. Bank of America will never ask for it.",
        "legit",
        "A real OTP message GIVES you a code and warns you to keep it secret. "
        "Scam messages instead ASK you to send one."),
    _item(
        "q-legit-2fa", "Google",
        "New sign-in to your Google account from a new device. If this was not "
        "you, change your password at myaccount.google.com/security.",
        "legit",
        "Real security alerts never demand immediate action through a pasted "
        "link — they point you to the official site and let you decide."),
    _item(
        "q-legit-mpesa", "M-PESA",
        "M-PESA: You have received KSh 2,500 from JOHN KAMAU on 13/12/26 at "
        "10:42 AM. New balance: KSh 8,150.",
        "legit",
        "Brand names alone prove nothing — but this message only reports a fact. "
        "No code request, no link, no urgency: nothing to exploit."),
    _item(
        "q-legit-delivery", "DHL",
        "Your DHL parcel 7729381 has cleared customs and arrives Tuesday. Track "
        "it at dhl.com/track.",
        "legit",
        "Tracking on the brand's real domain (dhl.com) with no payment demand is "
        "routine logistics. Scam clones of this add a 'customs fee'."),
    _item(
        "q-legit-appointment", "Bright Smile Clinic",
        "Reminder: dental appointment Thursday 3:00 PM at Bright Smile Clinic. "
        "Reply C to confirm or R to reschedule.",
        "legit",
        "Replying C or R is harmless — the message asks for no money, code or "
        "link. Safe interactions stay this boring."),
    _item(
        "q-legit-school", "Mombasa School",
        "Dear parents, term 2 school fees are due by Friday. Pay via the school "
        "portal at payments.mombasaschool.ac.ke. — Principal's office",
        "legit",
        "A real notice names you specifically, uses the institution's own "
        "domain, and gives you days — not hours — to act."),
]


def start_quiz() -> dict:
    """Return a shuffled quiz (ids + texts only — answers stay server-side)."""
    items = QUIZ_ITEMS[:]
    random.shuffle(items)
    return {
        "count": len(items),
        "questions": [
            {"id": it["id"], "text": it["text"], "claimed_sender": it["claimed_sender"]}
            for it in items
        ],
    }


def check_answer(qid: str, answer: str) -> dict | None:
    """Grade one answer and return the reveal (None if qid unknown)."""
    it = next((x for x in QUIZ_ITEMS if x["id"] == qid), None)
    if it is None:
        return None
    answer = (answer or "").strip().lower()
    correct = answer == it["expected"]
    result = analyze(it["text"], it["claimed_sender"])
    return {
        "correct": correct,
        "expected": it["expected"],
        "teach": it["teach"],
        "verdict": result["verdict"],
        "score": result["score"],
        "flags": result["flags"][:4],
    }


def calibration_report() -> list[dict]:
    """Engine verdict vs expected label for every item — used by the tests."""
    out = []
    for it in QUIZ_ITEMS:
        r = analyze(it["text"], it["claimed_sender"])
        if it["expected"] == "scam":
            ok = r["verdict"] == VERDICT_SCAM
            detail = f'score {r["score"]} (needs >= {SCAM_THRESHOLD})'
        else:
            ok = r["score"] < SUSPICIOUS_THRESHOLD
            detail = f'score {r["score"]} (needs < {SUSPICIOUS_THRESHOLD})'
        out.append({"id": it["id"], "expected": it["expected"], "ok": ok, "detail": detail})
    return out
