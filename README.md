# AI Opportunity Shield — AI for Bharat Edition

A fresher-focused job/internship scam screening prototype with an explainable multi-agent workflow, local RAG knowledge retrieval, optional Gemini generation, optional Google Web Risk lookup, and English/Telugu UI explanations.

## What is genuinely implemented?

- **Generative AI:** Optional Gemini API integration. The model receives the detected evidence, URL checks and retrieved knowledge, and must explain only that evidence. If no API key is configured or the API fails, a local bilingual fallback is used.
- **RAG:** Local `knowledge_base/*.txt` documents are retrieved using TF-IDF cosine similarity (scikit-learn). If sklearn is unavailable, token-overlap retrieval is used. Retrieved chunks are passed into the Gemini prompt.
- **Agentic workflow:** A deterministic orchestrator delegates to Text Risk Agent, Link Verification Agent, RAG Knowledge Agent and Explanation Agent. Each tool returns structured evidence and the orchestrator composes the report. This is a bounded, tool-using agent workflow, not an autonomous agent with unrestricted actions.
- **Telugu + English:** Telugu script detection, Telugu scam phrase patterns, Telugu fallback safety guidance, English guidance and browser speech input (`te-IN` / `en-IN`) where supported.
- **URL checks:** URL parsing, HTTPS/shortener/punycode heuristics. Optional Google Safe Browsing v4 lookup when a key is configured. A no-match is never treated as proof of safety.
- **Sample verification:** Included high-risk and lower-risk sample messages. This is a demonstration dataset, not a live job-board or employer-registry integration.

## Run locally (Windows)

1. Install Python 3.10 or newer.
2. Extract this ZIP and open the folder in VS Code.
3. Open Terminal and run:

```powershell
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
copy .env.example .env
py app.py
```

4. Open `http://127.0.0.1:5000` in Chrome.
5. Click **Load scam example**, then **Analyze opportunity**. Try the normal sample and a Telugu sample too.

If `py` is not recognized, use `python`.

## Enable Generative AI (optional)

1. Create an API key in Google AI Studio: https://aistudio.google.com/app/apikey
2. Open `.env` and set `GEMINI_API_KEY=your_key_here`.
3. Keep `GEMINI_MODEL=gemini-2.5-flash` or change it to a model available to your account.
4. Restart `py app.py`.

Gemini free-tier availability, model access, rate limits and data terms can change. Check current terms and never put your API key in frontend JavaScript or commit `.env` to GitHub.

## Enable URL reputation lookup (optional)

1. Create a Google Cloud project and enable the Web Risk API.
2. Create an API key and put it in `.env` as `GOOGLE_WEB_RISK_API_KEY=...`.
3. Restart the app.

Google Web Risk Lookup API pricing currently includes up to 100,000 lookup calls per month at no cost; confirm current quotas and billing terms in Google Cloud before use. The prototype does not follow redirects or fetch arbitrary submitted URLs, reducing SSRF risk.

## Voice

The microphone button uses the browser Web Speech API when available. Browser support and installed language packs vary. The selected speech locale is `en-IN` or `te-IN`. Text-to-speech can be added using browser `speechSynthesis` and the voices available on the device; no voice provider API is required for a simple demo.

## Architecture

Browser UI -> Flask `/api/analyze` -> bounded agent orchestrator:
1. Text Risk Agent: transparent weighted rules.
2. Link Verification Agent: local URL heuristics and optional Safe Browsing lookup.
3. RAG Knowledge Agent: retrieve relevant chunks from local RBI / Cyber Crime / checklist notes.
4. Explanation Agent: Gemini evidence-grounded explanation or local fallback.
5. Result composer: risk score, risk band, evidence, sources, agent trace and checklist.

## Risk scoring

Configured text indicators add fixed points; URL reputation can add a bounded risk adjustment. Score is capped at 100. Below 30 = Low, 30–59 = Medium, 60+ = High. This is a heuristic screening score, not a calibrated probability. It is not trained or validated on a representative dataset.

## Safety, limitations and truthful demo claims

- The app does not confirm that a company or recruiter is genuine.
- It does not search live job boards or government company registries.
- Sample opportunities are local examples, not live job listings.
- URL format checks are not full website security scans.
- Safe Browsing no-match does not prove a URL is safe.
- Telugu support is an initial prototype, not comprehensive Telugu NLP.
- A model can make mistakes. The UI shows deterministic evidence separately.
- Do not upload identity, banking or credential information.
- A low score is not proof of legitimacy and a high score is not a legal finding of fraud.

## Suggested live demo

1. Load the high-risk example and show payment, guaranteed salary and no-interview findings.
2. Point to the evidence snippets and agent activity.
3. Show retrieved RBI safety guidance.
4. Switch output to Telugu and analyze a Telugu message such as:
   `ఉద్యోగం ఖాయం. రిజిస్ట్రేషన్ ఫీజు ₹999 చెల్లించండి. ఇంటర్వ్యూ అవసరం లేదు.`
5. Load the normal example and explain that low risk does not certify the employer.
6. Explain Gemini and Safe Browsing are optional API integrations configured using server-side `.env` keys.

## Project structure

- `app.py` — Flask API, detection, URL checks, RAG, orchestration and Gemini.
- `templates/index.html` — UI.
- `static/style.css`, `static/app.js` — responsive frontend and voice input.
- `knowledge_base/` — local RAG documents.
- `.env.example` — optional API configuration.
- `SUBMISSION_REPORT.md` — hackathon report.
- `DEMO_SCRIPT.md` — judge presentation script.

## R1 — Multi-Input Scam Analysis

- Supports opportunity text analysis.
- Supports URL extraction and basic URL checks.
- Identifies suspicious indicators in submitted opportunities.
- Provides explanations in English and Telugu.

## R2 — Machine Learning Scam Detection

- Dataset: `data set/indian_job_scam_dataset.csv`
- Algorithm: TF-IDF + Logistic Regression
- Training script: `data set/ml/train_model.py`
- Saved model: `data set/ml/scam_model.joblib`
- Preliminary test accuracy: 83% (6 test samples).

**Note:** This is an initial prototype result based on a small illustrative dataset. It does not represent real-world detection accuracy.
