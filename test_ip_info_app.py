"""Automated tests for IP Info Finder."""

from unittest.mock import patch

import ip_info_app


def sample_ip_data():
    return {
        "ip": "203.0.113.10",
        "type": "IPv4",
        "city": "Sydney",
        "region": "New South Wales",
        "country": "Australia",
        "postal": "2000",
        "latitude": -33.86,
        "longitude": 151.20,
        "connection": {"isp": "Example ISP", "asn": 64500},
        "timezone": {"id": "Australia/Sydney"},
        "security": {"vpn": False, "proxy": False, "tor": False, "hosting": False, "anonymous": False},
    }


@patch("ip_info_app.check_external_blacklist", return_value="Not blacklisted")
def test_build_report_contains_ip_and_location(mock_blacklist):
    report = ip_info_app.build_report(sample_ip_data())
    assert "203.0.113.10" in report
    assert "Sydney" in report
    assert "Risk Level" in report


@patch("ip_info_app.check_external_blacklist", return_value="Not blacklisted")
def test_low_risk_when_no_security_indicators(mock_blacklist):
    result = ip_info_app.analyse_security(sample_ip_data())
    assert result["Risk Level"] == "Low"
    assert result["VPN Detected"] == "No"


@patch("ip_info_app.check_external_blacklist", return_value="Blacklisted")
def test_blacklisted_ip_becomes_high_or_medium_risk(mock_blacklist):
    result = ip_info_app.analyse_security(sample_ip_data())
    assert result["Blacklist Status"] == "Blacklisted"
    assert result["Risk Level"] in ["Medium", "High"]


@patch("ip_info_app.check_external_blacklist", return_value="Not blacklisted")
def test_vpn_indicator_changes_security_output(mock_blacklist):
    data = sample_ip_data()
    data["security"]["vpn"] = True
    result = ip_info_app.analyse_security(data)
    assert result["VPN Detected"] == "Yes"
    assert result["Risk Level"] in ["Low", "Medium", "High"]
