import requests

API_URL = "https://ipwho.is/"

def calculate_risk(data):
    security = data.get("security", {})
    risk = "Low"

    if security.get("proxy") or security.get("vpn") or security.get("tor"):
        risk = "Medium"

    if security.get("blacklisted"):
        risk = "High"

    return risk

def main():
    try:
        response = requests.get(API_URL, timeout=10)
        data = response.json()

        security = data.get("security", {})
        connection = data.get("connection", {})
        timezone = data.get("timezone", {})

        print("=" * 40)
        print("IP INFO FINDER - DOCKER VERSION")
        print("=" * 40)
        print(f"IP Address      : {data.get('ip', 'N/A')}")
        print(f"City            : {data.get('city', 'N/A')}")
        print(f"Region          : {data.get('region', 'N/A')}")
        print(f"Country         : {data.get('country', 'N/A')}")
        print(f"ISP             : {connection.get('isp', 'N/A')}")
        print(f"Timezone        : {timezone.get('id', 'N/A')}")
        print("-" * 40)
        print(f"VPN Detected    : {security.get('vpn', False)}")
        print(f"Proxy Detected  : {security.get('proxy', False)}")
        print(f"Tor Detected    : {security.get('tor', False)}")
        print(f"Blacklisted     : {security.get('blacklisted', False)}")
        print(f"Risk Level      : {calculate_risk(data)}")
        print("=" * 40)

    except Exception as e:
        print("Error: Could not retrieve IP information.")
        print(f"Details: {e}")

if __name__ == "__main__":
    main()
