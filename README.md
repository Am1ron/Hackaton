# AI Phishing Agent

An intelligent, automated email security agent developed during the AFM Hackathon. The agent automatically fetches, scans, and analyzes incoming emails, links, and attachments to detect phishing attempts, unauthorized file drops, and malicious domains using AI and threat intelligence integration.

---

## Core Features

* **Automated Mail Processing:** Continuously monitors incoming mailboxes, automatically parses content, and extracts indicators of compromise (IoCs).
* **AI-Driven Threat Assessment:** Leverages LLM capabilities to analyze text semantic triggers, detect social engineering, and calculate an overall anomaly score.
* **Multi-Layered File Inspection:**
    * Automatic MD5/SHA256 hash extraction from attachments.
    * VirusTotal API integration for real-time file reputation checking.
* **URL and Domain Intelligence:** Extracts and analyzes hyperlinks, domains, and sender reputations against known threat feeds.
* **Policy Enforcement (Black/White Lists):** Pre-defined lists for instant trusted handling or immediate blocking.
* **Automated Incident Response:** If an email or file hits a 100% Malicious threshold, the agent automatically blocks the threat and generates a comprehensive incident report.

---

## Repository Structure

* `soft/` — FastAPI backend, AI Agent prompt/orchestration logic, and threat intelligence integrations.
* `dataset/` — Sample email datasets and evaluation matrices used during the hackathon.
* `docker/` — Dockerfiles and orchestration configs for isolated deployment.
* `goal.md` — Original hackathon objectives, architecture design, and project roadmap.

---

## Technical Stack

* **Backend and API:** Python, FastAPI, Uvicorn
* **Threat Intel APIs:** VirusTotal API, URL/Domain parsers
* **Deployment:** Docker, Docker Compose

---

## Getting Started

### 1. Make the virtual environment.
I did it on the virtual venv of python3
```
python3 -m venv venv
source venv/bin/activate
```

### 2. Installing dependencies
```
pip install fastapi uvicorn httpx pydantic scikit-learn streamlit requests
```

### 3. How to run 
Run the backend:
```
uvicorn main:app --reload --port 8000
```
Run the frontend
```
python3 -m streamlit run app.py
```


