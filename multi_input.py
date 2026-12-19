from io import BytesIO
from pathlib import Path
import re
import fitz  # PyMuPDF; nee file lo vere library unte aa open line marchu
import joblib
from PIL import Image
import pytesseract

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "data set" / "ml" / "scam_model.joblib"

# Nee existing RISK_RULES dict ikkada paste cheyyi
RISK_RULES: dict[str, tuple[str, int]] = {}

try:
    SCAM_MODEL = joblib.load(MODEL_PATH)
except Exception:
    SCAM_MODEL = None


def extract_pdf(file_bytes: bytes) -> str:
    document = fitz.open(stream=file_bytes, filetype="pdf")
    text = ""
    for page in document:
        text += page.get_text() + "\n"
    document.close()
    return text


def extract_image(file_bytes: bytes) -> str:
    image = Image.open(BytesIO(file_bytes))
    return pytesseract.image_to_string(image)


def predict_with_ml(text: str) -> tuple[str | None, float | None]:
    cleaned = (text or "").strip()
    if SCAM_MODEL is None or not cleaned:
        return None, None

    label = str(SCAM_MODEL.predict([cleaned])[0])
    confidence = None
    if hasattr(SCAM_MODEL, "predict_proba"):
        probs = SCAM_MODEL.predict_proba([cleaned])[0]
        confidence = round(float(max(probs)), 4)
    return label, confidence


def analyse_opportunity(text: str) -> dict:
    content = text or ""
    score = 0
    indicators = []

    for category, (pattern, points) in RISK_RULES.items():
        if re.search(pattern, content, re.IGNORECASE):
            score += points
            indicators.append({"category": category, "points": points})

    ml_label, ml_confidence = predict_with_ml(content)

    if score >= 50:
        verdict = "high_risk"
    elif score >= 25:
        verdict = "medium_risk"
    else:
        verdict = "low_risk"

    return {
        "score": score,
        "verdict": verdict,
        "indicators": indicators,
        "ml_label": ml_label,
        "ml_confidence": ml_confidence,
    }