# AI Opportunity Shield — AI for Bharat
## AI-Based Opportunity Scam Detector for Freshers

### Problem statement
Freshers in India receive job and internship opportunities through job portals, social media, messaging groups and email. Fraudulent recruiters may impersonate companies, demand registration or training fees, promise unrealistic earnings, request sensitive credentials or share suspicious links. First-time applicants may not recognize these warning signs or may struggle to understand safety guidance in English. The project proposes a bilingual, explainable screening assistant that helps users inspect opportunity messages before acting.

### Target users
College students, recent graduates, first-time job seekers, internship applicants, placement cells and young people exploring work-from-home opportunities.

### Abstract
AI Opportunity Shield is a bilingual web prototype for screening job, internship and work-from-home messages. Users paste a recruiter message or opportunity description. A bounded agent workflow checks recruitment scam indicators, inspects submitted URLs, retrieves relevant safety guidance from a local knowledge base using RAG, and generates an evidence-grounded explanation through Gemini when configured. The interface presents a heuristic Low/Medium/High risk band, matched evidence, retrieved guidance, agent activity and a verification checklist. The initial build includes English and Telugu support and optional browser voice input. It is a decision-support prototype, not a definitive fraud detector or company authentication service.

### AI technology implementation
**Generative AI:** Google Gemini API is called from the Python backend. The prompt includes only the user's message, deterministic findings, URL inspection results and retrieved knowledge. The model is instructed not to invent company verification and to explain evidence in English or Telugu. A local fallback works without an API key.

**RAG:** Safety documents are stored in `knowledge_base/`. The retriever builds TF-IDF vectors and ranks documents by cosine similarity to the user's message. The best matching chunks are included in the generation prompt. Token-overlap retrieval is the fallback if scikit-learn is unavailable. The knowledge files cite RBI and National Cyber Crime Reporting Portal material.

**Agentic AI:** A bounded orchestrator coordinates four tool-like agents: Text Risk Agent, Link Verification Agent, RAG Knowledge Agent and Explanation Agent. Each agent performs a defined task and returns structured output. The orchestrator merges findings and records an activity trace. The design uses controlled tool orchestration rather than unrestricted autonomous actions.

**Indian language support:** Telugu script detection, initial Telugu warning patterns, Telugu fallback guidance and browser speech recognition with `te-IN` where supported. English uses `en-IN`. The Gemini prompt requests the detected language. This is an initial bilingual prototype and requires broader Telugu dataset testing.

### Working features
- Paste job/internship/work-from-home message.
- Identify payment requests, credential requests, unrealistic promises, no-interview claims and urgency.
- Extract and inspect links for HTTPS, shorteners and suspicious hostname cues.
- Optional Google Safe Browsing reputation lookup.
- Retrieve relevant RBI / cyber safety guidance using RAG.
- Optional Gemini-generated explanation.
- Risk score, Low/Medium/High band and evidence.
- Agent execution trace and safety checklist.
- English and Telugu result guidance.
- Optional browser voice input.
- Built-in high-risk and lower-risk sample cases.

### Technology stack
Python, Flask, HTML, CSS, JavaScript, Google Gemini API (optional), scikit-learn TF-IDF (RAG), Google Web Risk API (optional), python-dotenv and browser Web Speech API.

### Risk scoring and evaluation
The initial risk score is a transparent heuristic, not a probability. Configured warning indicators add fixed points; URL threat matches can add a bounded adjustment; score is capped at 100. Low is below 30, Medium is 30–59, High is 60 or above. A future evaluation should use a consented, labelled dataset of genuine and fraudulent examples and report precision, recall, F1, false-positive rate and performance separately for Telugu and English. Do not claim an accuracy percentage until such evaluation has been completed.

### Feasibility
The prototype runs on a standard laptop without a GPU. The base workflow and local RAG knowledge base work locally. Gemini and Safe Browsing require API keys and internet access. Free-tier eligibility and quotas can change.

### Innovation and social impact
The project combines evidence-first recruitment risk screening, local safety knowledge retrieval, optional generative explanations, a visible multi-agent workflow and Telugu-first accessibility. It focuses on a common vulnerability of first-time job seekers and aims to help them pause and verify before paying or sharing sensitive data.

### Limitations and responsible use
The project does not authenticate companies, recruiters or live job postings; it does not search live job boards or MCA company records. URL heuristics are not a complete security scan. Safe Browsing no-match does not mean safe. Telugu support is limited and needs testing. Gemini can make mistakes; deterministic evidence is shown separately. The score is not validated and may produce false positives or false negatives. Never submit passwords, OTPs, bank credentials or identity documents.

### Future scope
Add OCR for offer-letter PDFs and screenshots, richer Telugu/Hinglish NLP, Bhashini/AI4Bharat speech and translation integration, trusted employer verification through approved data sources, live job-board partnerships, human feedback, a labelled dataset and model evaluation.

### Conclusion
AI Opportunity Shield demonstrates a practical AI for Bharat prototype that makes recruitment scam warning signs more understandable to freshers. It combines deterministic evidence, retrieval-based safety knowledge and optional generative explanations in a bilingual interface while clearly communicating uncertainty.
