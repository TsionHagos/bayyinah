from typing import Any

import streamlit as st

from core.case import DEFAULT_WINDOW_MINUTES
from core.explain import explain_record

STATE_FILTERS = ("all", "live", "superseded", "deleted")
MAX_CHOICES = 500


def render_analysis(analysis: dict[str, Any]) -> None:
    deleted = sum(1 for r in analysis["records"] if r["status"] == "possibly_deleted")
    turns = sum(1 for r in analysis["records"] if r["artifact_type"] == "ai_turn")
    carved = sum(1 for r in analysis["records"] if r["artifact_type"] == "cached_file")
    pivots = analysis.get("pivot_links", [])
    cols = st.columns(6)
    cols[0].metric("Evidence records", analysis["record_count"])
    cols[1].metric("possibly_deleted", deleted)
    cols[2].metric("AI turns", turns)
    cols[3].metric("AI → browser pivots", len(pivots))
    cols[4].metric("Carved cache files", carved)
    cols[5].metric("Browser ↔ AI links", len(analysis["correlations"]))
    st.markdown("**Evidence-set hash (SHA-256)** — identical on every re-run of the same acquired set")
    st.code(analysis["evidence_set_sha256"], language=None)
    integrity = analysis["integrity"]
    (st.success if integrity["before"] and integrity["after"] else st.error)(
        f"Acquired copies intact before analysis: {integrity['before']} · unchanged after analysis: {integrity['after']}")
    st.dataframe(analysis["counts"], hide_index=True)
    if pivots:
        minutes = analysis.get("correlation_window_seconds", DEFAULT_WINDOW_MINUTES * 60) // 60
        st.subheader(f"AI-to-browser pivots (± {minutes} min)")
        st.dataframe(pivots, hide_index=True)
    if analysis["correlations"]:
        st.subheader("Browser visits to AI domains near AI-app records")
        st.dataframe(analysis["correlations"], hide_index=True)
    with st.expander(f"Parsing notes ({len(analysis['problems'])}) and excluded items ({len(analysis['items_excluded'])})"):
        for note in analysis["problems"]:
            st.write("• " + note)
        for excluded in analysis["items_excluded"]:
            st.write(f"• Excluded {excluded['item_id']}: {excluded['reason']}")
    with st.expander("Evidence table (first 500 records)"):
        st.dataframe(analysis["records"][:500], hide_index=True)
    render_explain(analysis["records"])
    render_audit(analysis.get("leveldb_audit", []))


def record_label(record: dict[str, str]) -> str:
    origin = record["origin_or_url"][:60]
    return (f"{record['event_time_utc'] or 'no time'} · {record['source_app']} · {record['artifact_type']} · "
            f"{origin} · {record['record_sha256'][:12]}")


def matching_records(records: list[dict[str, str]], app: str, text: str) -> list[dict[str, str]]:
    needle = text.lower().strip()
    chosen = [r for r in records if app == "all" or r["source_app"] == app]
    if needle:
        fields = ("artifact_type", "origin_or_url", "content_or_value", "record_key", "source_location", "record_sha256")
        chosen = [r for r in chosen if needle in " ".join(r[f] for f in fields).lower()]
    return chosen[:MAX_CHOICES]


def show_explanation(info: dict[str, Any]) -> None:
    st.markdown(f"**{info['title']}** — {info['what']}")
    st.markdown("**Source file**")
    st.code(info["source_file"], language=None)
    st.markdown("**Exact location inside it**")
    st.code(info["source_location"], language=None)
    st.markdown(f"**Produced by** `{info['parser']}`")
    for step in info["parser_steps"]:
        st.write("• " + step)
    st.markdown(f"**State: {info['state']}** — {info['state_meaning']}")
    if info["flags"]:
        st.dataframe(info["flags"], hide_index=True)
    st.markdown("**Check it yourself** (run from the case folder; works on a copy, never on the original)")
    st.code("\n".join(info["verify_steps"]), language="bash")
    st.caption(f"record_sha256 {info['record_sha256']}")


def render_explain(records: list[dict[str, str]]) -> None:
    st.subheader("Explain this record")
    apps = ["all"] + sorted({r["source_app"] for r in records})
    cols = st.columns(2)
    app = cols[0].selectbox("App", apps, key="explain_app")
    text = cols[1].text_input("Search type, URL, content, key, location or record hash", key="explain_text")
    chosen = matching_records(records, app, text)
    if not chosen:
        st.info("No record matches this filter.")
        return
    index = st.selectbox(f"Record ({len(chosen)} match)", range(len(chosen)),
                         format_func=lambda i: record_label(chosen[i]), key="explain_pick")
    show_explanation(explain_record(chosen[index]))


def audit_counts(audit: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for row in audit:
        group = groups.setdefault((row["source_app"], row["store"]), {
            "app": row["source_app"], "store": row["store"], "live": 0, "superseded": 0, "deleted": 0})
        group[row["state"]] += 1
    return [groups[key] for key in sorted(groups)]


def render_audit(audit: list[dict[str, Any]]) -> None:
    st.subheader("LevelDB record audit")
    st.caption("Every Local Storage and IndexedDB LevelDB entry with an explicit state. live = newest version of "
               "its key; superseded = an older, overwritten version; deleted = the key's newest entry is a "
               "deletion marker.")
    if not audit:
        st.info("No LevelDB stores were examined.")
        return
    st.dataframe(audit_counts(audit), hide_index=True)
    state = st.radio("Show", STATE_FILTERS, horizontal=True, key="audit_state")
    rows = [r for r in audit if state == "all" or r["state"] == state]
    st.dataframe(rows, hide_index=True)
