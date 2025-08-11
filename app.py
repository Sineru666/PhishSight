# app.py -- PhishSight (minimal MVP)
import os, time, json, base64
import requests
import streamlit as st
from dotenv import load_dotenv

load_dotenv()  # reads .env in working dir

URLSCAN_KEY = os.getenv("URLSCAN_API_KEY")
VT_KEY = os.getenv("VIRUSTOTAL_API_KEY")

st.set_page_config(page_title="PhishSight", layout="wide")
st.title("PhishSight — Phishing URL Triage (MVP)")

st.markdown("Paste a suspicious URL and click **Analyze**. Uses urlscan.io and VirusTotal (free tiers).")

url_input = st.text_input("Suspicious URL (include http:// or https://)")

col1, col2 = st.columns([2,1])

with col1:
    visibility = st.selectbox("urlscan visibility (use 'unlisted' for sensitive URLs)", ["public","unlisted","private"])
    run_urlscan = st.checkbox("Run urlscan.io (screenshot + detailed result)", value=True)
    run_vt = st.checkbox("Run VirusTotal (reputation + engines)", value=True)
    analyze_btn = st.button("Analyze")

with col2:
    st.write("API keys found:")
    st.write("urlscan:", "✅" if URLSCAN_KEY else "❌ (optional but recommended)")
    st.write("VirusTotal:", "✅" if VT_KEY else "❌ (recommended)")

def safe_normalize_url(u: str):
    u = u.strip()
    if u == "":
        return ""
    if not u.startswith("http://") and not u.startswith("https://"):
        u = "http://" + u
    return u

def submit_urlscan(u):
    headers = {'API-Key': URLSCAN_KEY, 'Content-Type': 'application/json'} if URLSCAN_KEY else {'Content-Type':'application/json'}
    data = {"url": u, "visibility": visibility}
    resp = requests.post("https://urlscan.io/api/v1/scan/", headers=headers, json=data, timeout=20)
    return resp

def poll_urlscan_result(result_api, wait_seconds=30, poll_interval=2):
    time.sleep(min(5, wait_seconds))
    deadline = time.time() + wait_seconds
    while time.time() < deadline:
        r = requests.get(result_api, timeout=10)
        if r.status_code == 200:
            return r.json()
        time.sleep(poll_interval)
    return None

def vt_scan_url(u):
    headers = {'x-apikey': VT_KEY}
    r = requests.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={'url': u}, timeout=15)
    return r

def poll_vt_analysis(analysis_id, wait_seconds=30, poll_interval=3):
    headers = {'x-apikey': VT_KEY}
    deadline = time.time() + wait_seconds
    while time.time() < deadline:
        r = requests.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", headers=headers, timeout=10)
        if r.status_code == 200:
            j = r.json()
            status = j.get('data', {}).get('attributes', {}).get('status')
            if status == 'completed':
                return j
        time.sleep(poll_interval)
    return None

def get_vt_item_from_analysis(analysis_id):
    headers = {'x-apikey': VT_KEY}
    r = requests.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}/item", headers=headers, timeout=10)
    if r.ok:
        return r.json()
    return None

if analyze_btn:
    url = safe_normalize_url(url_input)
    if not url:
        st.error("Please paste a URL first.")
    else:
        st.info(f"Analyzing: {url}")

        if run_urlscan:
            with st.spinner("Submitting to urlscan.io..."):
                try:
                    r = submit_urlscan(url)
                except Exception as e:
                    st.error(f"urlscan submission error: {e}")
                    r = None

            if r is None:
                st.warning("urlscan submission failed (network or timeout).")
            elif r.status_code not in (200,201):
                st.warning(f"urlscan returned {r.status_code}: {r.text[:200]}")
            else:
                js = r.json()
                uuid = js.get("uuid")
                result_api = js.get("api")
                st.write("urlscan result page:", f"https://urlscan.io/result/{uuid}/")
                with st.spinner("Waiting for urlscan to finish (10-30s)..."):
                    res = poll_urlscan_result(result_api, wait_seconds=30, poll_interval=2)
                if res:
                    st.success("urlscan finished — extracted key info below.")
                    if uuid:
                        screenshot_url = f"https://urlscan.io/screenshots/{uuid}.png"
                        st.image(screenshot_url, caption="urlscan screenshot (may be missing for some pages)", use_column_width=True)
                    st.subheader("urlscan summary (JSON snippet)")
                    st.json({
                        "final_url": res.get("page", {}).get("url"),
                        "ip": res.get("page", {}).get("ip"),
                        "server": res.get("page", {}).get("server"),
                        "status_code": res.get("page", {}).get("statuscode"),
                        "tags": res.get("task", {}).get("tags"),
                        "domains": res.get("page", {}).get("domain"),
                    })
                else:
                    st.warning("urlscan result did not return within timeout. You can open the result page link above manually.")

        vt_summary = None
        if run_vt:
            if not VT_KEY:
                st.warning("No VirusTotal API key found. Skip VT step or add VIRUSTOTAL_API_KEY to .env.")
            else:
                with st.spinner("Submitting to VirusTotal..."):
                    try:
                        resp = vt_scan_url(url)
                    except Exception as e:
                        st.error(f"VirusTotal submit error: {e}")
                        resp = None

                if resp and resp.status_code in (200, 201, 202):
                    data = resp.json().get("data", {})
                    analysis_id = data.get("id") or data.get("attributes", {}).get("id")
                    if analysis_id:
                        with st.spinner("Polling VirusTotal analysis (may take 10-30s)..."):
                            analysis = poll_vt_analysis(analysis_id, wait_seconds=40, poll_interval=3)
                        if analysis:
                            stats = analysis.get('data', {}).get('attributes', {}).get('stats')
                            item = None
                            if not stats:
                                item = get_vt_item_from_analysis(analysis_id)
                                if item:
                                    stats = item.get('data', {}).get('attributes', {}).get('last_analysis_stats') or item.get('data', {}).get('attributes', {}).get('stats')
                            vt_summary = {"analysis_status": analysis.get('data', {}).get('attributes', {}).get('status'), "stats": stats, "item": item}
                            st.subheader("VirusTotal summary")
                            st.write("Analysis ID:", analysis_id)
                            st.write("Status:", analysis.get('data', {}).get('attributes', {}).get('status'))
                            if stats:
                                st.write("last_analysis_stats:", stats)
                                engines = None
                                if item:
                                    engines = item.get('data', {}).get('attributes', {}).get('last_analysis_results')
                                if engines:
                                    flagged = {k:v for k,v in engines.items() if v.get('category') in ('malicious','suspicious')}
                                    if flagged:
                                        st.markdown("**Engines that flagged this URL:**")
                                        for name, obj in flagged.items():
                                            st.write(f"- {name}: {obj.get('category')} — {obj.get('result')}")
                                    else:
                                        st.write("No engines flagged this URL (or results unavailable).")
                            else:
                                st.write("No stats available from VirusTotal analysis response.")
                        else:
                            st.warning("VirusTotal analysis did not finish within timeout. You can check the analysis ID manually on VT.")
                    else:
                        st.warning("Could not find analysis id in VirusTotal response.")
                else:
                    if resp is not None:
                        st.warning(f"VirusTotal returned status {resp.status_code}: {resp.text[:200]}")

        st.markdown("---")
        st.header("Quick combined verdict")
        suspicious = False
        reasons = []
        if vt_summary and vt_summary.get("stats"):
            s = vt_summary["stats"]
            malicious = s.get("malicious", 0) or 0
            suspicious_count = s.get("suspicious", 0) or 0
            total_flagged = malicious + suspicious_count
            if total_flagged > 0:
                suspicious = True
                reasons.append(f"VirusTotal: {total_flagged} engines flagged this URL ({malicious} malicious).")
        try:
            urlscan_tags = []
            if 'res' in locals() and res:
                urlscan_tags = res.get("task", {}).get("tags") or []
                if any("phish" in t.lower() for t in urlscan_tags):
                    suspicious = True
                    reasons.append(f"urlscan: tags indicate phishing ({urlscan_tags}).")
        except Exception:
            pass

        if suspicious:
            st.error("Suspicious / Potentially malicious — do NOT visit the URL directly. See reasons below.")
            for r in reasons:
                st.write("-", r)
        else:
            st.success("No definite malicious signals from these free checks (not a guarantee).")

        st.info("Remediation tips: do not open the URL in your main browser; use isolated VM / sandbox; check email headers / source; block domain at network edge if confirmed.")
