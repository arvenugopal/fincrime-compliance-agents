"""Streamlit analyst UI for case queue, evidence, citations, and approve/reject decisions."""

from __future__ import annotations

import os

import requests
import streamlit as st

API_BASE = os.environ.get("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")

st.set_page_config(page_title="FinCrime Compliance Agents", layout="wide")
st.title("FinCrime Compliance Agents — Analyst Console")
st.caption("Reference build with synthetic data only. Not a production banking system.")

tenant = st.sidebar.selectbox("Bank Tenant", ["sg-bank", "my-bank"])
analyst_map = {"sg-bank": "priya-sg", "my-bank": "hafiz-my"}
analyst_id = st.sidebar.text_input("Analyst ID", value=analyst_map[tenant])
agent_filter = st.sidebar.selectbox(
    "Agent Filter", ["all", "aml_triage", "kyc_onboarding", "soc2_review"]
)

if st.sidebar.button("Verify Hash-Chained Audit Log"):
    res = requests.get(f"{API_BASE}/api/v1/audit/verify", timeout=5)
    st.sidebar.json(res.json())

params: dict[str, str] = {"tenant_id": tenant}
if agent_filter != "all":
    params["agent"] = agent_filter

try:
    cases = requests.get(f"{API_BASE}/api/v1/cases", params=params, timeout=5).json()
except requests.RequestException as exc:
    st.error(f"Cannot reach backend API at {API_BASE}: {exc}")
    st.stop()

st.subheader(f"Case Queue ({len(cases)} cases)")
if not cases:
    st.info(
        "No cases queued yet. Run `fincrime seed-demo` or POST to `/api/v1/aml/triage`, `/kyc/onboard`, or `/soc2/review`."
    )

for case in cases:
    with st.expander(
        f"[{case['status'].upper()}] {case['title']} — {case['risk_label']} ({case['agent']})"
    ):
        st.markdown(f"**Summary:** {case['summary']}")
        st.markdown(
            f"**Case ID:** `{case['case_id']}` | **Approval Action:** `{case.get('approval_action') or 'none'}`"
        )
        if case.get("citations"):
            st.markdown("**Citations:**")
            for c in case["citations"]:
                page_txt = f" (p.{c['page']})" if c.get("page") else ""
                st.write(f"- `{c['source_id']}`{page_txt} — {c['section']}: {c['excerpt']}")
        with st.form(key=f"decision-{case['case_id']}"):
            comment = st.text_input("Reviewer comment", key=f"c-{case['case_id']}")
            col1, col2 = st.columns(2)
            approve = col1.form_submit_button("Approve")
            reject = col2.form_submit_button("Reject")
            if approve or reject:
                dec = "approve" if approve else "reject"
                r = requests.post(
                    f"{API_BASE}/api/v1/cases/{case['case_id']}/decision",
                    json={"analyst_id": analyst_id, "decision": dec, "comment": comment},
                    timeout=5,
                )
                if r.status_code == 200:
                    st.success(f"Recorded {dec} by {analyst_id}")
                    st.rerun()
                else:
                    st.error(f"Denied ({r.status_code}): {r.text}")
