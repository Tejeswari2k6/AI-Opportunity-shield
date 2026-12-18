import os, re, json, ipaddress, socket
from urllib.parse import urlparse
from pathlib import Path
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

load_dotenv()
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
ROOT = Path(__file__).parent
KB_DIR = ROOT / "knowledge_base"

# Indicators are transparent heuristics. They are not a probability of fraud.
RULES = [
    {"id":"fee","label":"Upfront payment request","points":35,
     "patterns":[r"\bregistration fee\b",r"\bapplication fee\b",r"\bsecurity deposit\b",r"\bprocessing fee\b",r"\btraining fee\b",r"\brefundable deposit\b",r"\bpay\s*(?:₹|rs\.?|inr)?\s*[\d,]+",r"\bడబ్బు చెల్లించ",r"\bరిజిస్ట్రేషన్ ఫీజు\b",r"\bఫీజు చెల్లించ\b"],
     "why":"A request to pay money to obtain a job, interview, training slot or offer is a major warning sign."},
    {"id":"credentials","label":"Sensitive credential request","points":40,
     "patterns":[r"\bshare (?:your )?(?:otp|password|pin|cvv)\b",r"\bsend (?:your )?(?:otp|password|pin|cvv)\b",r"\baccount password\b",r"\bcard cvv\b",r"\bremote access\b",r"\bఓటిపి\b",r"\bపాస్‌వర్డ్\b"],
     "why":"Recruiters should not ask for OTPs, passwords, PINs, CVV or remote access."},
    {"id":"earnings","label":"Unrealistic earning or guarantee claim","points":15,
     "patterns":[r"\bguaranteed (?:job|income|salary|placement)\b",r"\bearn\s*₹?\s*[\d,]+\s*(?:per day|/day|daily)\b",r"\bno experience.{0,35}(?:high salary|high income)\b",r"\binstant income\b",r"\b100% placement guarantee\b",r"\bరోజుకు\s*₹?\s*[\d,]+\b"],
     "why":"Guaranteed jobs or unusually high earnings without credible role details should be checked carefully."},
    {"id":"no_interview","label":"Selection without a normal process","points":12,
     "patterns":[r"\bno interview\b",r"\bselected without interview\b",r"\binstant selection\b",r"\bjob confirmed immediately\b",r"\bఇంటర్వ్యూ లేకుండా\b"],
     "why":"Claims of instant selection without a meaningful screening process can be used to pressure applicants."},
    {"id":"urgency","label":"Pressure or urgency language","points":10,
     "patterns":[r"\blimited seats\b",r"\bact now\b",r"\bonly today\b",r"\bimmediate payment\b",r"\blast chance\b",r"\bఇప్పుడే చెల్లించండి\b"],
     "why":"Artificial deadlines can pressure applicants into skipping verification."},
    {"id":"vague","label":"Vague role or employer details","points":8,
     "patterns":[r"\bjust forward this message\b",r"\bno skills required\b",r"\bno work just earn\b",r"\bjob from home.{0,25}easy money\b"],
     "why":"Missing responsibilities, employer identity, selection steps or compensation terms make an opportunity hard to verify."}
]

def detect_language(text):
    return "te" if re.search(r"[\u0C00-\u0C7F]", text or "") else "en"

def text_scan(text):
    findings, score = [], 0
    for rule in RULES:
        hits = []
        for pattern in rule["patterns"]:
            m = re.search(pattern, text, flags=re.I)
            if m: hits.append(m.group(0))
        if hits:
            findings.append({"id":rule["id"],"label":rule["label"],"points":rule["points"],
                             "why":rule["why"],"evidence":"; ".join(dict.fromkeys(hits))[:240]})
            score += rule["points"]
    return findings, min(score, 100)

def extract_urls(text):
    candidates = re.findall(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', text or "", flags=re.I)
    clean = []
    for item in candidates:
        item = item.rstrip(".,);]}")
        if item not in clean: clean.append(item)
    return clean[:8]

SHORTENERS = {"bit.ly","tinyurl.com","t.co","cutt.ly","rb.gy","is.gd","shorturl.at","rebrand.ly"}

def inspect_url(raw_url):
    candidate = raw_url if raw_url.startswith(("http://","https://")) else "https://" + raw_url
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().strip(".")
        if not host or "." not in host:
            return {"url":raw_url,"status":"invalid","risk":"unknown","reasons":["URL could not be parsed as a public domain."]}
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return {"url":raw_url,"status":"blocked","risk":"unknown","reasons":["Private or local IP addresses are not checked."]}
        except ValueError:
            pass
        reasons = []
        if parsed.scheme != "https": reasons.append("The link does not use HTTPS.")
        if host in SHORTENERS: reasons.append("This is a URL-shortening domain; the final destination is hidden.")
        if host.startswith("xn--") or ".xn--" in host: reasons.append("The domain uses internationalized/punycode characters; inspect spelling carefully.")
        if re.search(r"(login|verify|secure|career|job|offer)[-_.].{0,18}(update|account|portal|india)", host):
            reasons.append("The hostname contains high-pressure account/job keywords; this is a heuristic, not proof.")
        result = {"url":raw_url,"host":host,"status":"checked locally","risk":"medium" if reasons else "unknown",
                  "reasons":reasons or ["No basic URL-format warning was detected. This does not establish that the site is safe."]}
        key = os.getenv("GOOGLE_WEB_RISK_API_KEY")
        if key:
            try:
                import requests
                endpoint = "https://webrisk.googleapis.com/v1/uris:search"
                params = [("key", key), ("uri", candidate),
                          ("threatTypes", "MALWARE"),
                          ("threatTypes", "SOCIAL_ENGINEERING"),
                          ("threatTypes", "UNWANTED_SOFTWARE")]
                response = requests.get(endpoint, params=params, timeout=8)
                if response.ok:
                    data = response.json()
                    if data.get("threat", {}).get("threatTypes"):
                        result["status"]="Google Safe Browsing match"
                        result["risk"]="high"
                        result["reasons"].insert(0,"Google Web Risk reported a threat match for this URL.")
                    else:
                        result["status"]="No Web Risk match returned"
                        result["reasons"].append("Google Safe Browsing returned no match; this is not a guarantee of safety.")
                else:
                    result["reasons"].append("Web Risk API was unavailable; local URL checks only.")
            except Exception:
                result["reasons"].append("Web Risk lookup failed; local URL checks only.")
        else:
            result["reasons"].append("Live reputation lookup is not configured. Add GOOGLE_WEB_RISK_API_KEY to enable it.")
        return result
    except Exception:
        return {"url":raw_url,"status":"error","risk":"unknown","reasons":["Could not inspect this URL."]}

def retrieve_knowledge(query, limit=3):
    """Small local RAG retriever: TF-IDF cosine similarity when sklearn is installed;
       otherwise transparent token-overlap retrieval."""
    docs = []
    for p in KB_DIR.glob("*.txt"):
        docs.append({"source":p.name,"text":p.read_text(encoding="utf-8")})
    if not docs: return []
    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.metrics.pairwise import cosine_similarity
        corpus = [d["text"] for d in docs] + [query]
        matrix = TfidfVectorizer(ngram_range=(1,2), stop_words="english").fit_transform(corpus)
        sims = cosine_similarity(matrix[-1], matrix[:-1]).ravel()
        ranked = sorted(zip(sims, docs), key=lambda x:x[0], reverse=True)[:limit]
        return [{"source":d["source"],"text":d["text"][:900],"similarity":round(float(s),3)} for s,d in ranked if s > 0]
    except Exception:
        terms = set(re.findall(r"\w+", query.lower()))
        ranked = []
        for d in docs:
            words = set(re.findall(r"\w+", d["text"].lower()))
            score = len(terms & words) / max(1,len(terms))
            ranked.append((score,d))
        ranked.sort(key=lambda x:x[0], reverse=True)
        return [{"source":d["source"],"text":d["text"][:900],"similarity":round(s,3)} for s,d in ranked[:limit] if s > 0]

def generate_explanation(text, language, findings, urls, url_results, retrieved, score, level):
    api_key = os.getenv("GEMINI_API_KEY")
    if api_key:
        try:
            from google import genai
            client = genai.Client(api_key=api_key)
            evidence = {"risk_score":score,"risk_level":level,"matched_indicators":findings,
                        "url_checks":url_results,"retrieved_knowledge":retrieved}
            lang_name = "Telugu" if language == "te" else "English"
            prompt = f"""You are Opportunity Shield, a cautious recruitment-safety assistant for Indian freshers.
Explain the supplied evidence in {lang_name}. Do not invent facts or claim a company is verified.
Use only supplied evidence and retrieved notes. If evidence is insufficient, say so.
Give: (1) short verdict, (2) reasons tied to evidence, (3) 3 practical next steps.
Never say low risk means safe. The numeric score is a heuristic, not probability.
OPPORTUNITY TEXT: {text[:5000]}
EVIDENCE JSON: {json.dumps(evidence, ensure_ascii=False)}
Return concise plain text."""
            response = client.models.generate_content(model=os.getenv("GEMINI_MODEL","gemini-2.5-flash"), contents=prompt)
            if response.text: return response.text.strip(), "Gemini API"
        except Exception as e:
            fallback = f"Generative AI was unavailable ({type(e).__name__}); showing evidence-based local explanation."
    else:
        fallback = "Gemini API is not configured; showing evidence-based local explanation."
    if language == "te":
        if level == "HIGH":
            body = "ఈ అవకాశంలో అధిక ప్రమాద సూచనలు కనిపించాయి. డబ్బు చెల్లించకండి; OTP, పాస్‌వర్డ్ లేదా బ్యాంకింగ్ వివరాలు పంచుకోకండి. కంపెనీ అధికారిక వెబ్‌సైట్‌లోని సంప్రదింపు వివరాల ద్వారా స్వతంత్రంగా ధృవీకరించండి."
        elif level == "MEDIUM":
            body = "కొన్ని అనుమానాస్పద సూచనలు కనిపించాయి. దరఖాస్తు చేయడానికి ముందు రిక్రూటర్, కంపెనీ డొమైన్, ఉద్యోగ బాధ్యతలు మరియు ఎంపిక ప్రక్రియను ధృవీకరించండి."
        else:
            body = "ఈ తనిఖీలో కొన్ని మాత్రమే హెచ్చరిక సూచనలు కనిపించాయి. ఇది ఉద్యోగం నిజమైనదని నిర్ధారణ కాదు; అధికారిక మార్గాల ద్వారా ఇంకా ధృవీకరించండి."
    else:
        if level == "HIGH":
            body = "This opportunity contains several strong warning signs. Do not pay or share OTPs, passwords or banking details. Verify the employer independently using contact details from its official website."
        elif level == "MEDIUM":
            body = "Some warning signs were found. Before applying, verify the recruiter, company domain, role responsibilities and selection process through independent official channels."
        else:
            body = "Few configured warning signs were found. This does not prove the opportunity is genuine. Complete the verification checklist before sharing information."
    if findings:
        body += "\n\nMatched evidence: " + "; ".join(f["label"] + " (" + f["evidence"] + ")" for f in findings)
    if url_results:
        body += "\n\nLink checks: " + "; ".join(u["host"] + ": " + u["status"] for u in url_results)
    return fallback + "\n\n" + body, "Local fallback"

def run_agents(text, preferred_language=None):
    lang = preferred_language if preferred_language in ('en', 'te') else detect_language(text)
    trace = []
    findings, score = text_scan(text)
    trace.append({"agent":"Text Risk Agent","action":"Scanned for recruitment scam indicators","status":"complete","details":f"{len(findings)} indicator categories matched"})
    urls = extract_urls(text)
    url_results = [inspect_url(u) for u in urls]
    trace.append({"agent":"Link Verification Agent","action":"Parsed links and checked URL characteristics / optional reputation API","status":"complete","details":f"{len(url_results)} URL(s) inspected"})
    retrieved = retrieve_knowledge(text)
    trace.append({"agent":"RAG Knowledge Agent","action":"Retrieved relevant safety guidance from local knowledge base","status":"complete","details":f"{len(retrieved)} knowledge chunk(s) retrieved"})
    url_high = any(u.get("risk")=="high" for u in url_results)
    if url_high: score = min(100, score + 30)
    elif any(u.get("risk")=="medium" for u in url_results): score = min(100, score + 8)
    level = "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
    explanation, model = generate_explanation(text, lang, findings, urls, url_results, retrieved, score, level)
    trace.append({"agent":"Explanation Agent","action":"Generated evidence-grounded explanation","status":"complete","details":model})
    return {"language":lang,"score":score,"level":level,"findings":findings,"urls":url_results,
            "knowledge":retrieved,"explanation":explanation,"agent_trace":trace,
            "checklist":[
                "Open the employer website by typing its address yourself; do not rely only on the message link.",
                "Check that the recruiter's email domain matches the employer's official domain.",
                "Call or email the employer using contact details independently found on its official website.",
                "Do not pay registration, interview, security, laptop or training fees to obtain a job.",
                "Never share OTPs, passwords, PINs, CVV or remote-access permissions.",
                "Read the role, salary, location, contract and selection process before accepting."
            ],
            "disclaimer":"Screening aid only. A low score is not proof of legitimacy; a high score is not a legal finding of fraud."}

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/api/analyze", methods=["POST"])
def analyze_api():
    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()
    if len(text) < 20: return jsonify({"error":"Paste at least 20 characters of the opportunity message."}), 400
    if len(text) > 12000: return jsonify({"error":"Please keep the message below 12,000 characters."}), 400
    return jsonify(run_agents(text, data.get("language")))

@app.route("/api/health")
def health():
    return jsonify({"status":"ok","gemini_configured":bool(os.getenv("GEMINI_API_KEY")),
                    "web_risk_configured":bool(os.getenv("GOOGLE_WEB_RISK_API_KEY"))})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
