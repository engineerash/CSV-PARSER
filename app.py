import io
import re
import zipfile
from collections import Counter

import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="QRadar Raw Log CSV Parser",
    page_icon="🛡️",
    layout="wide",
)

# Dark-mode styling matching a SOC dashboard aesthetic (#0f172a)
st.markdown(
    """
    <style>
    .stApp {
        background-color: #0f172a;
        color: #f8fafc;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Regex patterns for supported log formats
SYSLOG_STD_RE = re.compile(
    r"^(<\d+>)\s*([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$",
    re.DOTALL,
)
SYSLOG_PRI_RE = re.compile(r"^(<\d+>)(.*)$", re.DOTALL)
KV_SPACE_RE = re.compile(r'([A-Za-z0-9_.-]+)=("(?:[^"\\]|\\.)*"|\S*)')


def detect_raw_column(df: pd.DataFrame) -> str:
    """Auto-select the most likely raw payload column."""
    candidates = ["raw_event", "payload", "raw", "message", "event", "log"]
    lower_map = {c.lower(): c for c in df.columns}
    for cand in candidates:
        if cand in lower_map:
            return lower_map[cand]
    # Fallback: column with the highest average string length
    avg_lens = {
        c: df[c].dropna().astype(str).str.len().mean() if df[c].notna().any() else 0
        for c in df.columns
    }
    return max(avg_lens, key=avg_lens.get)


def parse_windows_message(msg: str) -> dict:
    """Optionally extract common nested fields from Windows Security/Sysmon Message text."""
    extracted = {}
    if not msg:
        return extracted
    patterns = {
        "msg_account_name": r"Account Name:\s*([^\r\n]+?)(?:\s{2,}|Account Domain:|$)",
        "msg_account_domain": r"Account Domain:\s*([^\r\n]+?)(?:\s{2,}|Logon ID:|$)",
        "msg_logon_id": r"Logon ID:\s*(0x[0-9a-fA-F]+)",
        "msg_object_name": r"Object Name:\s*([^\r\n]+?)(?:\s{2,}|Handle ID:|$)",
        "msg_object_type": r"Object Type:\s*([^\r\n]+?)(?:\s{2,}|Object Name:|$)",
        "msg_process_name": r"Process Name:\s*([^\r\n]+?)(?:\s{2,}|Access Request|$)",
        "msg_process_id": r"Process ID:\s*(0x[0-9a-fA-F]+|\d+)",
    }
    for key, pat in patterns.items():
        m = re.search(pat, msg)
        if m:
            extracted[key] = m.group(1).strip()
    return extracted


def parse_single_row(raw_text: str, parse_nested_win_msg: bool = False) -> tuple[str, dict]:
    """Parse one raw log event and return (detected_log_source, parsed_dict)."""
    s = str(raw_text).strip() if pd.notna(raw_text) else ""
    parsed: dict = {}

    if not s:
        return "EMPTY", parsed

    # 1. Tab-separated key=value (MicrosoftExchange, WindowsLog / Sysmon, etc.)
    if "\t" in s:
        m = SYSLOG_STD_RE.match(s)
        if m:
            parsed["syslog_priority"] = m.group(1)
            parsed["syslog_timestamp"] = m.group(2)
            parsed["syslog_host"] = m.group(3)
            body = m.group(4)
        else:
            body = s

        extras = []
        for token in body.split("\t"):
            token = token.strip()
            if not token:
                continue
            if "=" in token:
                k, v = token.split("=", 1)
                k, v = k.strip(), v.strip()
                if k in parsed and parsed[k] != v:
                    parsed[f"{k}_extra"] = v
                else:
                    parsed[k] = v
            else:
                extras.append(token)

        if extras:
            parsed["unparsed_parts"] = " | ".join(extras)

        # Determine log source name
        agent = parsed.get("AgentDevice")
        if agent == "WindowsLog" and parsed.get("AgentLogFile"):
            log_source = f"WindowsLog_{parsed['AgentLogFile']}"
            if parse_nested_win_msg and "Message" in parsed:
                parsed.update(parse_windows_message(parsed["Message"]))
        elif agent:
            log_source = agent
        else:
            log_source = "Tab_KV_Unknown"

        return re.sub(r"[^A-Za-z0-9_.-]", "_", log_source), parsed

    # 2. Space-separated key=value (FortiGate, PAN-OS syslog KV, etc.)
    m_pri = SYSLOG_PRI_RE.match(s)
    if m_pri:
        parsed["syslog_priority"] = m_pri.group(1)
        rest = m_pri.group(2).strip()
    else:
        rest = s

    kv_matches = list(KV_SPACE_RE.finditer(rest))
    if len(kv_matches) >= 3:
        for m in kv_matches:
            k = m.group(1).strip()
            v = m.group(2)
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                v = v[1:-1]
            if k in parsed and parsed[k] != v:
                parsed[f"{k}_extra"] = v
            else:
                parsed[k] = v

        # Identify FortiGate vs generic KV
        if "devid" in parsed or "devname" in parsed:
            subtype = parsed.get("subtype", parsed.get("type", "log"))
            log_source = f"FortiGate_{subtype}"
        else:
            log_source = "Space_KV_Log"

        return re.sub(r"[^A-Za-z0-9_.-]", "_", log_source), parsed

    # 3. Fallback for unstructured lines
    parsed["unparsed_raw"] = s
    return "UNKNOWN", parsed


def sanitize_sheet_name(name: str, existing: set[str]) -> str:
    """Create a unique, Excel-safe sheet name (<= 31 chars)."""
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name)[:31] or "Sheet"
    candidate = clean
    i = 1
    while candidate in existing:
        suffix = f"_{i}"
        candidate = f"{clean[:31 - len(suffix)]}{suffix}"
        i += 1
    existing.add(candidate)
    return candidate


def cap_excel_cells(df: pd.DataFrame) -> pd.DataFrame:
    """Truncate any cell exceeding Excel's 32,767-character limit."""
    out = df.copy()
    for col in out.columns:
        if out[col].dtype == object:
            out[col] = out[col].apply(
                lambda v: v[:32764] + "..." if isinstance(v, str) and len(v) > 32767 else v
            )
    return out


# ---------------- UI ----------------
st.title("🛡️ QRadar Raw Log CSV Parser")
st.caption(
    "Upload a CSV containing raw QRadar events (`raw_event` or `payload`). "
    "Events are automatically detected, split by log source, and exported as clean CSVs or an Excel workbook."
)

uploaded_file = st.file_uploader("Upload raw CSV file", type=["csv"])

if uploaded_file is not None:
    try:
        df_in = pd.read_csv(uploaded_file, encoding="utf-8-sig")
    except UnicodeDecodeError:
        uploaded_file.seek(0)
        df_in = pd.read_csv(uploaded_file, encoding="latin-1")

    st.success(f"Loaded **{len(df_in):,}** rows × **{len(df_in.columns)}** columns")

    col1, col2, col3 = st.columns([2, 1, 1])
    with col1:
        default_raw = detect_raw_column(df_in)
        raw_col = st.selectbox(
            "Select the column containing raw log data",
            options=list(df_in.columns),
            index=list(df_in.columns).index(default_raw),
        )
    with col2:
        keep_orig_cols = st.checkbox("Keep original CSV columns", value=True)
    with col3:
        parse_win_msg = st.checkbox("Extract Windows `Message` fields", value=False)

    if st.button("Parse Log Sources", type="primary"):
        grouped: dict[str, list[dict]] = {}
        all_rows: list[dict] = []
        source_counts = Counter()

        other_cols = [c for c in df_in.columns if c != raw_col]

        with st.spinner("Parsing events..."):
            for idx, r in df_in.iterrows():
                base: dict = {"row_num": idx + 1}
                if keep_orig_cols:
                    for c in other_cols:
                        base[c] = r[c]

                log_src, parsed_fields = parse_single_row(
                    r[raw_col], parse_nested_win_msg=parse_win_msg
                )
                row_out = {**base, "detected_log_source": log_src, **parsed_fields}
                source_counts[log_src] += 1
                grouped.setdefault(log_src, []).append(row_out)
                all_rows.append(row_out)

        st.subheader("Detected Log Sources")
        summary_df = pd.DataFrame(
            [{"log_source": k, "event_count": v} for k, v in source_counts.most_common()]
        )
        st.dataframe(summary_df, use_container_width=True)

        # Build ZIP of individual CSVs
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for src, rows in grouped.items():
                src_df = pd.DataFrame(rows).dropna(axis=1, how="all")
                zf.writestr(
                    f"{src}_parsed.csv",
                    src_df.to_csv(index=False, encoding="utf-8-sig"),
                )
        zip_buf.seek(0)

        # Build multi-sheet Excel workbook
        xlsx_buf = io.BytesIO()
        used_sheets: set[str] = set()
        with pd.ExcelWriter(xlsx_buf, engine="openpyxl") as writer:
            summary_df.to_excel(
                writer, sheet_name=sanitize_sheet_name("Summary", used_sheets), index=False
            )
            all_df = cap_excel_cells(pd.DataFrame(all_rows))
            all_df.to_excel(
                writer, sheet_name=sanitize_sheet_name("All_Events", used_sheets), index=False
            )
            for src, rows in grouped.items():
                src_df = cap_excel_cells(pd.DataFrame(rows).dropna(axis=1, how="all"))
                src_df.to_excel(
                    writer,
                    sheet_name=sanitize_sheet_name(src, used_sheets),
                    index=False,
                )
        xlsx_buf.seek(0)

        dl1, dl2 = st.columns(2)
        with dl1:
            st.download_button(
                "📦 Download All Log Sources (ZIP of CSVs)",
                data=zip_buf,
                file_name="parsed_log_sources.zip",
                mime="application/zip",
                use_container_width=True,
            )
        with dl2:
            st.download_button(
                "📊 Download Combined Excel (.xlsx)",
                data=xlsx_buf,
                file_name="parsed_log_sources.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                use_container_width=True,
            )

        st.divider()
        st.subheader("Preview & Individual Downloads")

        tabs = st.tabs([f"{src} ({len(rows)})" for src, rows in grouped.items()])
        for tab, (src, rows) in zip(tabs, grouped.items()):
            with tab:
                src_df = pd.DataFrame(rows).dropna(axis=1, how="all")
                st.dataframe(src_df, use_container_width=True)
                st.download_button(
                    f"⬇️ Download {src}_parsed.csv",
                    data=src_df.to_csv(index=False, encoding="utf-8-sig"),
                    file_name=f"{src}_parsed.csv",
                    mime="text/csv",
                    key=f"dl_{src}",
                )
