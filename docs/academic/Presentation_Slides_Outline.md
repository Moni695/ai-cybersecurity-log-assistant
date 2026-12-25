# Project Presentation Slide Deck Outline (15 Slides)
**Title:** AI Cybersecurity Log Analysis Assistant  
**Course:** MCA Final-Year Individual Project

1. **Slide 1 — Title Slide:** Project Title, Student Name, Guide Name, Department, Institution, Year.
2. **Slide 2 — Motivation & Problem Statement:** Log volume, heterogeneous formats, alert fatigue, conflating statistical anomalies with cyberattacks.
3. **Slide 3 — Objectives & Scope:** End-to-end defensive log analytics from LogHub acquisition to PDF reporting; human-in-the-loop design.
4. **Slide 4 — System Architecture:** Layered FastAPI + Streamlit + SQLite + Scikit-learn + RAG/LLM diagram.
5. **Slide 5 — Official LogHub Dataset Collection:** 19 datasets across Distributed, Supercomputer, OS, Mobile, Server categories; Zenodo API + checksums + raw immutability.
6. **Slide 6 — Intelligent Parsing & 14-Field Normalization:** ParserRegistry, 10+ dataset-specific parsers, nullable sparse attributes, quality audits.
7. **Slide 7 — Exploratory Data Analysis (EDA):** Hourly/daily patterns, severity breakdown, conditional IP/user analytics, missing-value matrix.
8. **Slide 8 — ML Anomaly Detection Pipeline:** Feature engineering, `ColumnTransformer`, Isolation Forest vs LOF vs Statistical vs Supervised RF, 4-tier classification taxonomy.
9. **Slide 9 — Security Rules & Event Correlation:** Repeated auth failures, failure-to-success chains, entity-anchored time windows, explicit grouping reasons.
10. **Slide 10 — LLM Integration & Prompt-Injection Defense:** 6-section explanation format, facts vs hypotheses separation, `<untrusted_log_data>` sandboxing, offline fallback.
11. **Slide 11 — RAG Cybersecurity Knowledge Assistant:** `knowledge_base/` (MITRE, OWASP, NIST, OS/Web docs), SentenceTransformers + ChromaDB/FAISS + TF-IDF fallback, verified citations.
12. **Slide 12 — REST API & Database Schema:** 10 normalized SQLAlchemy tables + 18+ FastAPI endpoints with Swagger UI.
13. **Slide 13 — 8-Page SOC Streamlit Dashboard:** Walkthrough of Dashboard, Dataset Manager, Log Explorer, Anomaly Detection, Incident Investigation, AI Assistant, Reports, Settings.
14. **Slide 14 — Testing, Security Controls & PDF Reporting:** Pytest suite (positive, negative, ZipSlip, upload ceiling, E2E) + 15-section ReportLab PDFs.
15. **Slide 15 — Limitations, Future Scope & Conclusion:** Honest boundaries, scalability roadmap, key takeaways & Q&A.
