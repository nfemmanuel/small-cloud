"""The same Rivals checker on Streamlit, for the sharing sessions to compare against.

Deploy on share.streamlit.io with this file as the app. Reads the same data as our tool.
"""
import json
from pathlib import Path

import streamlit as st  # package-provided

DATA = Path(__file__).resolve().parent.parent / "tools" / "rivals"
HEROES = json.loads((DATA / "heroes.json").read_text(encoding="utf-8"))["rows"]
TEAM_UPS = json.loads((DATA / "team_ups.json").read_text(encoding="utf-8"))["rows"]
NAMES = {h["id"]: h["name"] for h in HEROES}

st.title("Team comp checker")
picked = st.multiselect("Pick up to six heroes", list(NAMES), format_func=NAMES.get, max_selections=6)

if picked:
    roles = {}
    for h in HEROES:
        if h["id"] in picked:
            for r in h["roles"]:
                roles[r] = roles.get(r, 0) + 1
    st.subheader("Your comp")
    st.write(", ".join(f"{r}: {n}" for r, n in roles.items()))
    st.subheader("Active team-ups")
    active = [u for u in TEAM_UPS if u["anchor_id"] in picked and u["partner_id"] in picked]
    for u in active:
        st.markdown(f"**{u['name']}** ({NAMES[u['anchor_id']]} + {NAMES[u['partner_id']]}): {u['effect']}")
    if not active:
        st.write("None.")
