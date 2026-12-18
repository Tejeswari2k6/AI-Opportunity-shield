# 4-minute hackathon demo

**0:00–0:30 — Problem:** Freshers may receive fake internship/job messages asking for registration fees, promising unrealistic salary or requesting sensitive details. Language barriers can make safety guidance harder to access.

**0:30–1:15 — High-risk test:** Click “Load scam example” and Analyze. Show the risk score, matched payment/earnings/no-interview indicators and exact evidence.

**1:15–1:45 — RAG:** Show the retrieved RBI Be(A)ware note. Explain that the app retrieves relevant safety information from its local knowledge base and passes it to the explanation step.

**1:45–2:15 — Agent workflow:** Show Text Risk Agent, Link Verification Agent, RAG Knowledge Agent and Explanation Agent in the activity trace. Explain each is a bounded tool with structured output.

**2:15–2:50 — Telugu:** Select Telugu and analyze:
`ఉద్యోగం ఖాయం. రిజిస్ట్రేషన్ ఫీజు ₹999 చెల్లించండి. ఇంటర్వ్యూ అవసరం లేదు.`
Show Telugu guidance. Try microphone only if browser speech recognition is supported.

**2:50–3:20 — Lower-risk example:** Load the normal internship example. Explain that fewer matched warnings do not certify the employer.

**3:20–4:00 — Technology and limitations:** Gemini is optional and runs server-side; TF-IDF powers local RAG; Safe Browsing is optional. Be clear that this MVP does not verify company identity or search live job listings. Future work includes trusted employer integrations, OCR, better Telugu NLP and measured evaluation.
