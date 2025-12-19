import requests

VT_API_KEY = os.getenv("VT_API_KEY")

def check_virustotal(ioc):
    if not VT_API_KEY:
        return {"notice": "VirusTotal API key not provided"}
    try:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
        headers = {"x-apikey": VT_API_KEY}
        r = requests.get(url, headers=headers)
        return r.json()
    except:
        return None

