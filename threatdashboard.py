import streamlit as st
import requests
from ipwhois import IPWhois
import base64
import re

VT_API_KEY = st.secrets["VT_API_KEY"]
ABUSEIPDB_API_KEY = st.secrets["ABUSEIPDB_API_KEY"]

st.title("🛡️Threat Intelligence Tool ")

ioc = st.text_input("Enter IP or any Domain To Check:")


def detect_ioc_type(value):
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", value):
        return "ip"
    if re.match(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$", value):
        return "hash"
    if value.startswith("http://") or value.startswith("https://"):
        return "url"
    if "." in value:
        return "domain"
    return "unknown"

def vt_url_for(ioc_value, ioc_type):
    if ioc_type == "ip":
        return f"https://www.virustotal.com/api/v3/ip_addresses/{ioc_value}"

    if ioc_type == "domain":
        return f"https://www.virustotal.com/api/v3/domains/{ioc_value}"

    if ioc_type == "hash":
        return f"https://www.virustotal.com/api/v3/files/{ioc_value}"

    if ioc_type == "url":
        url_id = base64.urlsafe_b64encode(ioc_value.encode()).decode().strip("=")
        return f"https://www.virustotal.com/api/v3/urls/{url_id}"

    return None


if st.button("Analyze"):
    if not ioc:
        st.error("Please enter an indicator.")
    else:
        with st.spinner("Querying Threat Intelligence Feeds..."):
            
            ioc_type = detect_ioc_type(ioc)
            st.success(f"🔍 Detected IOC Type: **{ioc_type.upper()}**")

            col1, col2 = st.columns(2)

            with col1:
                st.subheader("🛡️ VirusTotal")
                vt_url = vt_url_for(ioc, ioc_type)
                headers = {"x-apikey": VT_API_KEY}
                try:
                    resp = requests.get(vt_url, headers=headers, timeout=10)
                    if resp.status_code == 200:
                        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                        
                        subcol_a, subcol_b = st.columns(2)
                        subcol_a.metric(label="✅ Harmless", value=stats.get("harmless", 0))
                        subcol_b.metric(label="🚨 Malicious", value=stats.get("malicious", 0))
                    else:
                        st.error(f"VirusTotal error: {resp.status_code}")
                except Exception as e:
                    st.error(f"VirusTotal Error: {e}")

            with col2:
                if ioc_type == "ip":
                    st.subheader("⚠️ AbuseIPDB")
                    try:
                        url = "https://api.abuseipdb.com/api/v2/check"
                        headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
                        params = {"ipAddress": ioc, "maxAgeInDays": 90}
                        resp = requests.get(url, headers=headers, params=params, timeout=10)

                        if resp.status_code == 200:
                            abuse_score = resp.json()["data"].get("abuseConfidenceScore", 0)
                          
                            st.metric(label="Abuse Confidence Score", value=f"{abuse_score}%")
                        else:
                            st.error("AbuseIPDB lookup failed.")
                    except Exception as e:
                        st.error(f"AbuseIPDB Error: {e}")

          
            if ioc_type == "ip":
                st.divider()
                st.subheader("📌 WHOIS Summary")
                try:
                    whois = IPWhois(ioc).lookup_rdap()
                    st.write(f"**Organization:** {whois.get('network', {}).get('name', 'N/A')}")
                    st.write(f"**Country:** {whois.get('asn_country_code', 'N/A')}")
                    st.write(f"**ASN:** {whois.get('asn', 'N/A')}")
                except Exception as e:
                    st.warning(f"WHOIS lookup not available or failed.")