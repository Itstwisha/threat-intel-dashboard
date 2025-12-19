from fastapi import FastAPI
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware

from backend.otx_api import check_otx
from backend.shodan_api import check_shodan
from backend.vt_api import check_virustotal
from backend.mitre_mapper import map_to_mitre


# -------------------------
# FastAPI App Setup
# -------------------------
app = FastAPI(title="Threat Intelligence Dashboard")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # dev only
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# -------------------------
# Request Model
# -------------------------
class IOCRequest(BaseModel):
    ioc: str


# -------------------------
# Helper: Detect IOC Type
# -------------------------
def detect_ioc_type(ioc: str) -> str:
    if ioc.count(".") == 3 and all(p.isdigit() for p in ioc.replace(".", "")):
        return "IPv4"
    elif len(ioc) in [32, 40, 64]:
        return "hash"
    else:
        return "domain"


# -------------------------
# Main Analysis Endpoint
# -------------------------
@app.post("/analyze")
def analyze_ioc(req: IOCRequest):
    ioc = req.ioc.strip()
    ioc_type = detect_ioc_type(ioc)

    result = {
        "ioc": ioc,
        "type": ioc_type,
        "otx": {},
        "shodan": {},
        "virustotal": {},
        "mitre": [],
        "intel_note": ""
    }

    # -------------------------
    # OTX Intelligence
    # -------------------------
    if ioc_type == "IPv4":
        result["otx"] = check_otx("IPv4", ioc)
        result["shodan"] = check_shodan(ioc)
        result["virustotal"] = check_virustotal(ioc)

    elif ioc_type == "domain":
        result["otx"] = check_otx("domain", ioc)

    else:  # hash
        result["otx"] = check_otx("file", ioc)

    # -------------------------
    # MITRE Mapping (Primary)
    # -------------------------
    tags = []
    if result["otx"] and isinstance(result["otx"], dict):
        tags = result["otx"].get("tags", [])

    mitre = map_to_mitre(tags)

    # -------------------------
    # MITRE Heuristic Fallback
    # -------------------------
    if not mitre:
        if ioc_type == "domain" and any(
            k in ioc.lower() for k in ["login", "verify", "secure", "account", "update"]
        ):
            mitre = ["T1566"]  # Phishing

        elif ioc_type == "IPv4":
            mitre = ["T1071"]  # Command & Control (generic infra)

        elif ioc_type == "hash":
            mitre = ["T1059"]  # Command & Scripting Interpreter

        result["intel_note"] = (
            "No OTX community pulses found. "
            "MITRE techniques inferred using heuristic analysis."
        )

    result["mitre"] = mitre

    return result


# -------------------------
# Health Check (Optional)
# -------------------------
@app.get("/")
def health():
    return {"status": "Threat Intelligence Dashboard running"}
