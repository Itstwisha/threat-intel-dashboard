# Threat Intelligence Dashboard

A web-based Threat Intelligence Dashboard that enriches Indicators of Compromise (IOCs) using open-source intelligence sources and maps findings to **MITRE ATT&CK techniques**.
Designed to simulate real-world SOC and Threat Intelligence workflows.

---

## Features

* IOC analysis for **IP addresses, domains, and hashes**
* Threat enrichment using:

  * AlienVault OTX
  * Shodan InternetDB
  * VirusTotal (optional)
* **MITRE ATT&CK mapping**

  * Community-based mapping when intelligence is available
  * Heuristic-based inference when coverage is limited
* Web dashboard built with **FastAPI + JavaScript**
* JSON-based analyst-ready output
* Secure API key handling using environment variables

---

## How MITRE Mapping Works

This project uses a **two-layer MITRE mapping approach**, similar to professional threat intelligence platforms:

1. **Community Intelligence Mapping**

   * Uses OTX pulse tags (when available)
   * Maps known threat behaviors to ATT&CK techniques

2. **Heuristic Fallback Mapping**

   * When no community intel exists, techniques are inferred based on:

     * IOC type (IP / domain / hash)
     * Behavioral indicators (e.g., phishing-style domains)
   * Ensures meaningful MITRE output even for low-coverage IOCs

This reflects real-world intelligence gaps and analyst workflows.

---

## Project Structure

```
threat-intel-dashboard/
│── backend/
│   ├── main.py
│   ├── otx_api.py
│   ├── shodan_api.py
│   ├── vt_api.py
│   └── mitre_mapper.py
│
│── frontend/
│   ├── index.html
│   └── app.js
│
│── data/
│   └── mitre_mapping.json
│
│── reports/
│── README.md
│── .gitignore
```

---

## Tech Stack

* **Backend:** Python, FastAPI
* **Frontend:** HTML, JavaScript, Tailwind CSS
* **Threat Intel:** AlienVault OTX, Shodan InternetDB, VirusTotal
* **Frameworks:** MITRE ATT&CK
* **Security:** Environment variables, `.gitignore`

---

## How to Run Locally

### Install dependencies

```bash
pip install fastapi uvicorn requests python-dotenv
```

---

### Set up API keys (local only)

Create a `.env` file in the project root:

```
OTX_API_KEY=your_otx_api_key
VT_API_KEY=your_virustotal_api_key
```

---

### Start backend server

```bash
uvicorn backend.main:app --reload
```

Backend runs at:

```
http://127.0.0.1:8000
```

---

### Start frontend

```bash
cd frontend
python3 -m http.server 5500
```

Open in browser:

```
http://127.0.0.1:5500/index.html
```

---

## Example Test IOCs

```
login-secure-paypal-verification.com   → Phishing (T1566)
8.8.8.8                               → Infrastructure / C2 (T1071)
e3b0c44298fc1c149afbf4c8996fb924       → Malware Execution (T1059)
```

---

## Sample Output (Truncated)

```json
{
  "ioc": "login-secure-paypal-verification.com",
  "type": "domain",
  "mitre": ["T1566"],
  "intel_note": "MITRE techniques inferred using heuristic analysis."
}
```

---

## Security Considerations

* API keys are stored using environment variables
* Sensitive files are excluded using `.gitignore`
* No credentials or secrets are committed to GitHub

---

## Future Enhancements

* MITRE technique names and tactics
* Confidence scoring (High / Medium / Low)
* IOC history and trend analysis
* Batch IOC analysis
* Export reports to CSV / PDF
* Deployment to cloud (Render / Fly.io)

---

## Author

**Twisha Sharma**
Cybersecurity | Threat Intelligence | SOC & IR Projects

GitHub: [https://github.com/Itstwisha](https://github.com/Itstwisha)
