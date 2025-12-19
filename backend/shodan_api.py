import requests

def check_shodan(ip):
    try:
        url = f"https://internetdb.shodan.io/{ip}"
        r = requests.get(url)
        if r.status_code == 200:
            return r.json()
    except:
        return None

