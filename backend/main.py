from dotenv import load_dotenv
load_dotenv()
from fastapi import FastAPI
from pydantic import BaseModel
from backend.otx_api import check_otx
from backend.shodan_api import check_shodan
from backend.vt_api import check_virustotal
from backend.mitre_mapper import map_to_mitre
from fastapi.middleware.cors import CORSMiddleware


app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # allow all domains (for development)
    allow_credentials=True,
    allow_methods=["*"],          # allow POST, GET, OPTIONS, etc.
    allow_headers=["*"],
)


class IOCRequest(BaseModel):
    ioc: str

@app.post("/analyze")
def analyze_ioc(req: IOCRequest):
    ioc = req.ioc

    result = {
        "ioc": ioc,
        "otx": check_otx("IPv4", ioc) if "." in ioc else check_otx("domain", ioc),
        "shodan": check_shodan(ioc),
        "virustotal": check_virustotal(ioc)
    }

    tags = []
    if result["otx"] and "tags" in result["otx"]:
        tags = result["otx"]["tags"]

    result["mitre"] = map_to_mitre(tags)

    return result

