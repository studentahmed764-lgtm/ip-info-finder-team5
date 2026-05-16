"""
IP Info Finder - Team 5
Network Automation Group Project

Features:
- Retrieves public IP and location information using REST API
- Checks VPN/Proxy/Tor/Hosting indicators when available
- Performs a simple blacklist/reputation check
- Allows saving the report to a text file
- Supports GUI mode for demo and CLI mode for Docker/CI
"""

import argparse
import datetime as dt
import ipaddress
import json
import tkinter as tk
from tkinter import messagebox, filedialog
from typing import Dict, Any

import requests

PRIMARY_API = "https://ipwho.is/"
BLACKBOX_API = "https://blackbox.ipinfo.app/lookup/{}"

# Local sample blacklist list for demonstration and testing.
# In a real production system this would be replaced by a managed threat feed.
LOCAL_BLACKLIST = {
    "1.1.1.1",   # sample only
    "8.8.8.8",   # sample only
}

LAST_REPORT = ""


def fetch_ip_data() -> Dict[str, Any]:
    """Fetch IP information from the public REST API."""
    response = requests.get(PRIMARY_API, timeout=10)
    response.raise_for_status()
    data = response.json()

    if data.get("success") is False:
        raise RuntimeError(data.get("message", "API request failed"))

    return data


def is_private_or_reserved(ip_text: str) -> bool:
    """Return True if the IP address is private, loopback, multicast, or reserved."""
    try:
        ip_obj = ipaddress.ip_address(ip_text)
        return bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_link_local
        )
    except ValueError:
        return False


def check_external_blacklist(ip_text: str) -> str:
    """
    Check a simple public blacklist lookup service.
    Returns a human-readable status. If the external service is not available,
    the application continues using local checks.
    """
    try:
        response = requests.get(BLACKBOX_API.format(ip_text), timeout=5)
        if response.status_code == 200:
            result = response.text.strip().upper()
            if result == "Y":
                return "Blacklisted"
            if result == "N":
                return "Not blacklisted"
        return "Unknown"
    except requests.RequestException:
        return "Unknown"


def analyse_security(ip_data: Dict[str, Any]) -> Dict[str, str]:
    """Analyse IP data and return security-related values."""
    ip_text = str(ip_data.get("ip", ""))
    security = ip_data.get("security", {}) or {}

    vpn = bool(security.get("vpn", False))
    proxy = bool(security.get("proxy", False))
    tor = bool(security.get("tor", False))
    hosting = bool(security.get("hosting", False))
    anonymous = bool(security.get("anonymous", False))

    local_blacklisted = ip_text in LOCAL_BLACKLIST
    external_status = check_external_blacklist(ip_text)

    if local_blacklisted or external_status == "Blacklisted":
        blacklist_status = "Blacklisted"
    elif external_status == "Not blacklisted":
        blacklist_status = "Not blacklisted"
    else:
        blacklist_status = "Not found in local blacklist / external result unknown"

    risk_score = 0
    risk_reasons = []

    if blacklist_status == "Blacklisted":
        risk_score += 3
        risk_reasons.append("blacklist match")
    if vpn:
        risk_score += 1
        risk_reasons.append("VPN detected")
    if proxy:
        risk_score += 1
        risk_reasons.append("proxy detected")
    if tor:
        risk_score += 2
        risk_reasons.append("Tor detected")
    if hosting:
        risk_score += 1
        risk_reasons.append("hosting/data centre IP")
    if anonymous:
        risk_score += 1
        risk_reasons.append("anonymous connection indicator")
    if is_private_or_reserved(ip_text):
        risk_score += 1
        risk_reasons.append("private/reserved IP range")

    if risk_score >= 4:
        risk_level = "High"
    elif risk_score >= 2:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "Blacklist Status": blacklist_status,
        "VPN Detected": "Yes" if vpn else "No",
        "Proxy Detected": "Yes" if proxy else "No",
        "Tor Detected": "Yes" if tor else "No",
        "Hosting IP": "Yes" if hosting else "No",
        "Risk Level": risk_level,
        "Risk Reason": ", ".join(risk_reasons) if risk_reasons else "No major risk indicators detected",
    }


def build_report(ip_data: Dict[str, Any]) -> str:
    """Build the formatted application report."""
    connection = ip_data.get("connection", {}) or {}
    timezone = ip_data.get("timezone", {}) or {}
    security_result = analyse_security(ip_data)

    report = f"""
====================================================
                 IP INFO FINDER
====================================================
Generated      : {dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

NETWORK INFORMATION
----------------------------------------------------
IP Address     : {ip_data.get('ip', 'Not available')}
IP Type        : {ip_data.get('type', 'Not available')}
City           : {ip_data.get('city', 'Not available')}
Region         : {ip_data.get('region', 'Not available')}
Country        : {ip_data.get('country', 'Not available')}
Postal Code    : {ip_data.get('postal', 'Not available')}
ISP            : {connection.get('isp', 'Not available')}
ASN            : {connection.get('asn', 'Not available')}
Timezone       : {timezone.get('id', 'Not available')}
Latitude       : {ip_data.get('latitude', 'Not available')}
Longitude      : {ip_data.get('longitude', 'Not available')}

SECURITY / REPUTATION CHECK
----------------------------------------------------
Blacklist      : {security_result['Blacklist Status']}
VPN Detected   : {security_result['VPN Detected']}
Proxy Detected : {security_result['Proxy Detected']}
Tor Detected   : {security_result['Tor Detected']}
Hosting IP     : {security_result['Hosting IP']}
Risk Level     : {security_result['Risk Level']}
Reason         : {security_result['Risk Reason']}

NOTES
----------------------------------------------------
IP geolocation is estimated from public network records and may not
show the user's exact physical location.
====================================================
""".strip()
    return report


def run_cli() -> None:
    """Run the application in command-line mode for Docker and CI/CD demos."""
    data = fetch_ip_data()
    print(build_report(data))


def fetch_gui() -> None:
    """Fetch and display IP information in the GUI."""
    global LAST_REPORT
    output_box.config(state="normal")
    output_box.delete("1.0", tk.END)
    output_box.insert(tk.END, "Fetching IP information and security checks...\n")
    output_box.config(state="disabled")
    root.update()

    try:
        data = fetch_ip_data()
        LAST_REPORT = build_report(data)
        output_box.config(state="normal")
        output_box.delete("1.0", tk.END)
        output_box.insert(tk.END, LAST_REPORT)
        output_box.config(state="disabled")
    except Exception as error:
        messagebox.showerror("Application Error", f"Could not retrieve IP information.\n\nDetails: {error}")
        clear_gui()


def clear_gui() -> None:
    """Clear the GUI output area."""
    global LAST_REPORT
    LAST_REPORT = ""
    output_box.config(state="normal")
    output_box.delete("1.0", tk.END)
    output_box.insert(tk.END, "Click 'Fetch IP Information' to start.")
    output_box.config(state="disabled")


def save_report_gui() -> None:
    """Save the latest report to a text file."""
    if not LAST_REPORT:
        messagebox.showinfo("No Report", "Please fetch IP information before saving a report.")
        return

    file_path = filedialog.asksaveasfilename(
        defaultextension=".txt",
        filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
        title="Save IP Report",
    )
    if file_path:
        with open(file_path, "w", encoding="utf-8") as file:
            file.write(LAST_REPORT)
        messagebox.showinfo("Saved", "Report saved successfully.")


def run_gui() -> None:
    """Create and run the Tkinter GUI."""
    global root, output_box

    root = tk.Tk()
    root.title("IP Info Finder - Team 5")
    root.geometry("760x680")
    root.resizable(False, False)

    tk.Label(root, text="IP Info Finder", font=("Arial", 24, "bold")).pack(pady=(18, 5))
    tk.Label(root, text="Network Automation Project - Team 5", font=("Arial", 12)).pack(pady=(0, 8))
    tk.Label(
        root,
        text="Public IP lookup, blacklist check, VPN/proxy indicators and report export.",
        font=("Arial", 10),
    ).pack(pady=(0, 12))

    button_frame = tk.Frame(root)
    button_frame.pack(pady=5)

    tk.Button(button_frame, text="Fetch IP Information", width=22, font=("Arial", 11, "bold"), command=fetch_gui).grid(row=0, column=0, padx=5)
    tk.Button(button_frame, text="Save Report", width=14, font=("Arial", 11), command=save_report_gui).grid(row=0, column=1, padx=5)
    tk.Button(button_frame, text="Clear", width=10, font=("Arial", 11), command=clear_gui).grid(row=0, column=2, padx=5)

    output_box = tk.Text(root, height=29, width=88, font=("Consolas", 9), state="normal")
    output_box.pack(pady=15)
    output_box.insert(tk.END, "Click 'Fetch IP Information' to start.")
    output_box.config(state="disabled")

    tk.Label(root, text="Created by Team 5 | Python + Tkinter + REST API + Docker + CI/CD", font=("Arial", 9)).pack(pady=(0, 10))
    root.mainloop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="IP Info Finder application")
    parser.add_argument("--cli", action="store_true", help="Run in command-line mode")
    args = parser.parse_args()

    if args.cli:
        run_cli()
    else:
        run_gui()
