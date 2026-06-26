# AI Shield

## 1. Description
So the topic means about data and information security, detect of cyber threads and so on.
I think that one of the main problems on system is endpoint (staff). Basically most attack and incidents are coming by Social Engineering.
So make the agent which work on endpoint host, can:
* Detect the phishing mails 
* Check the files for malware and so on.
* Check the links for malicious 
* Automatically get ad to block or additionally add to white list

---

## 2. Requirements
Generate new AI solutions, additionally about agent:
* Speed of threat detection
* Agent must just get advice or remind. **But CANNOT AUTOMATICALLY BLOCK OR ADD TO BLACK LIST**
* Notifications about tickets

---

## 3. Solutions
Endpoint Guardian is a comprehensive EDR/XDR (Endpoint Detection and Response) system integrated with an AI-powered SOC (Security Operations Center) autopilot. 

The solution consists of a lightweight intelligent agent deployed on endpoints (analyst workstations, servers) and a central response console. It intercepts attacks at the most critical stage—the host—preventing lateral movement and data leaks.

---

## 4. Key Components & Modules

### Module 1: AI Anti-Phishing
* **Objective:** Detect social engineering and malicious attachments.
* **Technology:** NLP model (text/command classifier) analyzing the context of incoming emails, documents, and downloaded scripts.

### Module 2: Behavioral Host Anomaly Detection
* **Objective:** Detect unauthorized access and account compromise.
* **Technology:** Anomaly ML model (Isolation Forest) analyzing process graphs (e.g., `excel.exe` spawning `powershell.exe` and attempting to access sensitive local directories).

### Module 3: Network Exfiltration Shield
* **Objective:** Prevent data leaks and C2 (Command & Control) communication.
* **Technology:** Real-time network packet and traffic volume monitoring. Detects abnormal spikes in outbound traffic or internal network scanning from a compromised host.

### Module 4: SOC Autopilot & Explainable AI (XAI)
* **Objective:** Automate SOC analyst workflow and interpret AI decisions.
* **Technology:** SHAP library for mathematical justification of anomalies + local LLM integration to generate human-readable reports mapped to the MITRE ATT&CK framework with actionable remediation scripts and advice (e.g., host isolation, token revocation guidelines) for manual confirmation.

---

## 5. MVP Technology Stack
* **Backend / AI Core:** Python, FastAPI
* **ML / NLP:** Scikit-learn (Isolation Forest, Logistic Regression), SHAP, Ollama
* **Analytics Dashboard (UI):** Streamlit
* **Simulation Environment:** Log stream emulator script (simulating realistic traffic mix: background noise + APT attack chain).
