# ScamRay 🔦

**X-ray for scam messages.** Paste any SMS, email or chat forward and ScamRay shows
every red flag — the exact quoted evidence, a plain-language reason, a risk score,
and what to do next. Built solo for **LaunchHacks V** (Dec 11–15, 2026).

**Live demo:** <https://scamray.onrender.com> — free tier sleeps when idle, so
the first load can take about a minute to wake.

![ScamRay analyzer](docs/shot-analyzer.png)

## The problem

Online fraud almost always starts with one message — a fake bank alert, a "boss"
asking for gift cards, a crypto doubling scheme. US consumers alone reported
**$12.5 billion** in fraud losses to the FTC in 2024, and the Global Anti-Scam
Alliance estimates **$1.03 trillion** lost worldwide in the same year. The people
most targeted — teens and grandparents — are handed a "delete it" at best, and a
score-only verdict at most. Nobody shows them *why*.

ScamRay shows why. Every detection is **deterministic and auditable**: each red
flag quotes the exact words or URL that triggered it. A language model never
decides anything — it only re-explains the engine's findings as a warm teacher,
and when no model is available the app stays fully functional with authored
explanations.

## How it works

```
message ──▶ deterministic engine ──▶ risk score (0-100) + verdict
             │                        │
             │  8 detector families   │
             │  URL · pressure ·      ▼
             │  payment · credential · flagged evidence + plain reasons
             │  bait · impersonation      │
             ▼                            ▼
        synergies                  LLM teacher layer (optional)
   (urgency+payment, prize+fee,   rephrases the engine's findings;
    URL+credentials escalate)     can never invent or overrule
                                        │
                                        ▼
                        readable report + voice playback + trainer
```

| Layer | What it does |
|---|---|
| **URL analysis** | typosquat detection (`paypa1.com` vs `paypal.com`), bare-IP hosts, punycode, shorteners, brand-in-foreign-domain, scam-heavy TLDs, plain http |
| **Pressure** | manufactured urgency, fear/authority language, private-channel redirects |
| **Payment** | gift cards, wires, "fees", crypto, impossible returns |
| **Credential** | "reply with the code" harvests — with a negative-guard so genuine *"never share this code"* bank texts stay clean |
| **Bait** | prizes you never entered, get-rich jobs, money-mule recruitment |
| **Impersonation** | generic greetings, sender-vs-content brand mismatch |
| **Synergies** | combinations escalate: prize + fee, urgency + payment, URL + credentials |

## Train your eye

The built-in trainer is 13 real-world patterns — 7 scams, 6 legit. The twist:
the engine must agree with the labels. A bank's genuine OTP text must score **0**,
while "reply with your PIN" must score **SCAM LIKELY**. This is enforced by a
calibration test in the suite, so the trainer can never quietly drift:

```
quiz: all 13 items calibrated ...... ok   (scams 65–100, legit 0)
```

## Try it

```bash
pip install -r requirements.txt
uvicorn backend.app:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000
```

**Deploy:** live at <https://scamray.onrender.com>, built from the repo's
`render.yaml` blueprint (Render "New +" → "Blueprint" → select this repo,
free tier). Any Python host that
can run `uvicorn backend.app:app` will do. On hosts without the AI runtime,
ScamRay runs in offline mode: engine, trainer and explanations all work; the
voice button uses the browser's built-in speech synthesis.

## API

| Endpoint | What it does |
|---|---|
| `POST /api/analyze` | `{message, claimed_sender?}` → verdict, score, flags with evidence, next steps |
| `GET /api/quiz/start` | shuffled trainer, answers stay server-side |
| `POST /api/quiz/answer` | grade one answer, reveal the flags you should have seen |
| `GET /api/health` | status + whether the AI teacher is live |

## Engineering

- **46/46 tests pass**, zero LLM dependency: engine units, URL edge cases,
  negative-guard cases, full quiz calibration, API contract, rate limiting.
- **Security:** CSP, `X-Frame-Options: DENY`, nosniff, Referrer-Policy,
  Permissions-Policy; 30 req/min per IP; strict input caps (422 above 4,000 chars);
  no external calls, no storage, nothing logged.
- **Accessibility (WCAG 2.1 AA):** keyboard-operable end to end (Tab, Enter,
  1/2 shortcut in the trainer), `aria-live` verdicts and feedback, bound labels,
  skip link, visible focus, reduced-motion support, AA contrast.
- **Honest AI:** the LLM layer is optional by design — on this dev machine it
  runs live; deployed it falls back to the deterministic summaries.

## AI use disclosure (LaunchHacks V requirement)

Parts of the code and copy were written with AI assistance (Z.ai GLM, via the
z-ai SDK). All architecture, detector design, calibration decisions, test
cases and product choices were human-directed and human-reviewed. This project
is an education tool and gives no warranty — when in doubt, verify with the
official app or website.

## License

MIT © 2026 Ariel Poghon
