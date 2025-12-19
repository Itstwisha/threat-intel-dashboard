import requests

OTX_API_KEY = os.getenv("OTX_API_KEY")

OTX_URL = "https://otx.alienvault.com/api/v1/indicators/{type}/{ioc}/general"

def check_otx(ioc_type, ioc):
    try:
        url = OTX_URL.format(type=ioc_type, ioc=ioc)
        headers = {"X-OTX-API-KEY": OTX_API_KEY}

        response = requests.get(url, headers=headers)
        data = response.json()

        #print("DEBUG OTX TAGS:", data.get("pulse_info", {}).get("tags", []))

        return {
            "pulse_count": len(data.get("pulse_info", {}).get("pulses", [])),
            "tags": data.get("pulse_info", {}).get("tags", []),
            "malware_families": data.get("pulse_info", {}).get("malware_families", [])
        }

    except Exception as e:
        return {"error": str(e)}
