
import os
import re
import ipaddress
from pathlib import Path
from urllib.parse import urlparse

import joblib
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024

ROOT = Path(__file__).resolve().parent
KB_DIR = ROOT / "knowledge_base"
ML_MODEL_PATH = ROOT / "data set" / "ml" / "scam_model.joblib"

# Load ML model
try:
    ml_model = joblib.load(ML_MODEL_PATH) if ML_MODEL_PATH.exists() else None
except Exception as e:
    print("ML model loading error:", e)
    ml_model = None


# Scam detection rules
RULES = [
    {
        "label": "Upfront payment request",
        "points": 35,
        "patterns": [
            r"registration fee",
            r"application fee",
            r"security deposit",
            r"processing fee",
            r"training fee",
            r"refundable deposit",
            r"pay\s*(?:₹|rs\.?|inr)?\s*[\d,]+"
        ],
        "why": "A genuine employer should not demand payment to provide a job."
    },
    {
        "label": "Sensitive information request",
        "points": 40,
        "patterns": [
            r"share your otp",
            r"send your otp",
            r"share password",
            r"send password",
            r"card cvv",
            r"remote access"
        ],
        "why": "Never share OTP, password, PIN or CVV with a recruiter."
    },
    {
        "label": "Unrealistic salary promise",
        "points": 15,
        "patterns": [
            r"guaranteed job",
            r"guaranteed income",
            r"instant income",
            r"100% placement guarantee",
            r"earn\s*₹?\s*[\d,]+\s*per day"
        ],
        "why": "Unrealistic salary or job guarantees should be verified."
    },
    {
        "label": "No interview selection",
        "points": 12,
        "patterns": [
            r"no interview",
            r"selected without interview",
            r"instant selection",
            r"job confirmed immediately"
        ],
        "why": "Instant selection without a proper process is suspicious."
    },
    {
        "label": "Urgency pressure",
        "points": 10,
        "patterns": [
            r"limited seats",
            r"act now",
            r"only today",
            r"immediate payment",
            r"last chance"
        ],
        "why": "Pressure tactics can make applicants skip verification."
    },
    {
        "label": "Vague job details",
        "points": 8,
        "patterns": [
            r"no skills required",
            r"no work just earn",
            r"just forward this message"
        ],
        "why": "Missing job responsibilities and employer details need verification."
    }
]


def detect_language(text):
    if re.search(r"[\u0C00-\u0C7F]", text):
        return "te"
    return "en"


def text_scan(text):
    findings = []
    score = 0

    for rule in RULES:
        matches = []

        for pattern in rule["patterns"]:
            found = re.findall(pattern, text, flags=re.I)
            matches.extend(found)

        if matches:
            findings.append({
                "label": rule["label"],
                "points": rule["points"],
                "why": rule["why"],
                "evidence": ", ".join(str(x) for x in matches[:3])
            })
            score += rule["points"]

    return findings, min(score, 100)


def extract_urls(text):
    urls = re.findall(
        r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
        text,
        flags=re.I
    )

    cleaned = []

    for url in urls:
        url = url.rstrip(".,);]}")
        if url not in cleaned:
            cleaned.append(url)

    return cleaned[:8]


def inspect_url(raw_url):
    candidate = raw_url

    if not candidate.startswith(("http://", "https://")):
        candidate = "https://" + candidate

    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()

        if not host or "." not in host:
            return {
                "url": raw_url,
                "risk": "unknown",
                "status": "Invalid URL",
                "reasons": ["Could not parse the domain."]
            }

        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return {
                    "url": raw_url,
                    "risk": "unknown",
                    "status": "Not checked",
                    "reasons": ["Private or local IP address."]
                }
        except ValueError:
            pass

        reasons = []

        if parsed.scheme != "https":
            reasons.append("HTTPS is not used.")

        if host.startswith("xn--") or ".xn--" in host:
            reasons.append("Domain uses encoded international characters.")

        if reasons:
            risk = "medium"
        else:
            risk = "unknown"
            reasons.append(
                "No basic URL warning found. This does not prove the website is safe."
            )

        return {
            "url": raw_url,
            "host": host,
            "risk": risk,
            "status": "Local URL check completed",
            "reasons": reasons
        }

    except Exception:
        return {
            "url": raw_url,
            "risk": "unknown",
            "status": "Error",
            "reasons": ["Unable to inspect URL."]
        }


def retrieve_knowledge(query):
    documents = []

    if not KB_DIR.exists():
        return documents

    for file in KB_DIR.glob("*.txt"):
        try:
            content = file.read_text(encoding="utf-8")
            documents.append({
                "source": file.name,
                "text": content[:900]
            })
        except Exception:
            continue

    if not documents:
        return []

    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.metrics.pairwise import cosine_similarity

        corpus = [d["text"] for d in documents] + [query]

        vectorizer = TfidfVectorizer(
            stop_words="english",
            ngram_range=(1, 2)
        )

        matrix = vectorizer.fit_transform(corpus)

        similarities = cosine_similarity(
            matrix[-1],
            matrix[:-1]
        ).flatten()

        ranked = sorted(
            zip(similarities, documents),
            key=lambda x: x[0],
            reverse=True
        )

        return [
            {
                "source": doc["source"],
                "text": doc["text"],
                "similarity": round(float(score), 3)
            }
            for score, doc in ranked[:3]
            if score > 0
        ]

    except Exception:
        return documents[:3]


def generate_explanation(
    text, lang, findings, urls,
    url_results, retrieved, score, level
):
    if lang == "te":
        if level == "HIGH":
            explanation = (
                "ఈ ఉద్యోగ అవకాశంలో ఎక్కువ ప్రమాద సూచనలు ఉన్నాయి. "
                "డబ్బు చెల్లించవద్దు. OTP లేదా పాస్‌వర్డ్ పంచుకోవద్దు. "
                "కంపెనీ అధికారిక వెబ్‌సైట్ ద్వారా ధృవీకరించండి."
            )
        elif level == "MEDIUM":
            explanation = (
                "ఈ అవకాశంలో కొన్ని అనుమానాస్పద సూచనలు ఉన్నాయి. "
                "కంపెనీ మరియు రిక్రూటర్ వివరాలను ధృవీకరించండి."
            )
        else:
            explanation = (
                "కొన్ని మాత్రమే హెచ్చరిక సూచనలు కనిపించాయి. "
                "ఇది నిజమైన ఉద్యోగమని నిర్ధారణ కాదు."
            )
    else:
        if level == "HIGH":
            explanation = (
                "This opportunity contains strong warning signs. "
                "Do not pay money or share OTPs and passwords. "
                "Verify the employer independently."
            )
        elif level == "MEDIUM":
            explanation = (
                "Some suspicious indicators were found. "
                "Verify the employer and recruiter before applying."
            )
        else:
            explanation = (
                "Few warning indicators were found. "
                "This does not prove that the opportunity is genuine."
            )

    if findings:
        explanation += "\n\nMatched indicators:\n"
        for finding in findings:
            explanation += (
                "- " + finding["label"] + ": "
                + finding["evidence"] + "\n"
            )

    if url_results:
        explanation += "\nURL checks:\n"
        for result in url_results:
            explanation += (
                "- " + result["url"] + ": "
                + result["status"] + "\n"
            )

    return explanation, "Local explanation engine"


def run_agents(text, preferred_language=None):

    lang = (
        preferred_language
        if preferred_language in ("en", "te")
        else detect_language(text)
    )

    trace = []

    # Agent 1: Text Risk Agent
    findings, score = text_scan(text)

    trace.append({
        "agent": "Text Risk Agent",
        "action": "Scanned recruitment scam indicators",
        "status": "complete",
        "details": f"{len(findings)} indicator categories matched"
    })

    # Agent 2: ML Scam Detection Model
    ml_prediction = "unavailable"

    if ml_model is not None:
        try:
            ml_prediction = str(
                ml_model.predict([text])[0]
            )
        except Exception as e:
            print("Prediction error:", e)

    trace.append({
        "agent": "ML Scam Detection Model",
        "action": "TF-IDF and Logistic Regression prediction",
        "status": (
            "complete"
            if ml_prediction in ["scam", "genuine"]
            else "unavailable"
        ),
        "details": f"ML prediction: {ml_prediction}"
    })

    # Agent 3: Link Verification Agent
    urls = extract_urls(text)
    url_results = [inspect_url(url) for url in urls]

    trace.append({
        "agent": "Link Verification Agent",
        "action": "Checked URL characteristics",
        "status": "complete",
        "details": f"{len(url_results)} URLs inspected"
    })

    # Agent 4: RAG Knowledge Agent
    retrieved = retrieve_knowledge(text)

    trace.append({
        "agent": "RAG Knowledge Agent",
        "action": "Retrieved local safety guidance",
        "status": "complete",
        "details": f"{len(retrieved)} knowledge chunks retrieved"
    })

    # Combine URL risk with rule-based score
    if any(u.get("risk") == "high" for u in url_results):
        score = min(100, score + 30)
    elif any(u.get("risk") == "medium" for u in url_results):
        score = min(100, score + 8)

    level = (
        "HIGH" if score >= 60
        else "MEDIUM" if score >= 30
        else "LOW"
    )

    # Agent 5: Explanation Agent
    explanation, model = generate_explanation(
        text,
        lang,
        findings,
        urls,
        url_results,
        retrieved,
        score,
        level
    )

    trace.append({
        "agent": "Explanation Agent",
        "action": "Generated evidence-based explanation",
        "status": "complete",
        "details": model
    })

    return {
        "language": lang,
        "score": score,
        "level": level,
        "ml_prediction": ml_prediction,
        "findings": findings,
        "urls": url_results,
        "knowledge": retrieved,
        "explanation": explanation,
        "agent_trace": trace,
        "checklist": [
            "Verify the employer using its official website.",
            "Check the recruiter's official email domain.",
            "Do not pay registration or interview fees.",
            "Never share OTP, password, PIN or CVV.",
            "Check job responsibilities and salary details.",
            "Confirm the selection process independently."
        ],
        "disclaimer": (
            "Screening aid only. A low score does not prove legitimacy. "
            "A high score is not a legal finding of fraud."
        )
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze_api():

    data = request.get_json(silent=True) or {}

    text = (data.get("text") or "").strip()

    if len(text) < 20:
        return jsonify({
            "error": "Please enter at least 20 characters."
        }), 400

    if len(text) > 12000:
        return jsonify({
            "error": "Message must be below 12000 characters."
        }), 400

    result = run_agents(
        text,
        data.get("language")
    )

    return jsonify(result)


@app.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "ml_model_loaded": ml_model is not None
    })


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
