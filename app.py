import csv
import io
import json
import re
import zipfile
from collections import Counter

import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="Universal SOC Log Parser",
    page_icon="🛡️",
    layout="wide",
)

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0f172a;
        color: #f8fafc;
    }
    div[data-baseweb="popover"] ul {
        max-width: 720px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------- Regexes ----------------
SYSLOG_STD_RE = re.compile(
    r"^(<\d+>)\s*([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$",
    re.DOTALL,
)
SYSLOG_PRI_RE = re.compile(r"^(<\d+>)(.*)$", re.DOTALL)
LEEF_HDR_RE = re.compile(
    r"^(?:[A-Za-z0-9_.-]+(?:\s+[A-Za-z0-9_.-]+)?:\s*)?LEEF:([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]*)\|?(.*)$",
    re.DOTALL,
)
NGINX_ERR_RE = re.compile(
    r"(?:nginx:\s*)?\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s+\[(error|warn|info|crit|alert|emerg)\]\s+(\d+#\d+):\s+(?:\*(\d+)\s+)?(.*)$",
    re.DOTALL,
)
KV_SPACE_RE = re.compile(r'([A-Za-z0-9_.-]+)=("(?:[^"\\]|\\.)*"|\S*)')
KV_COMMA_SPLIT_RE = re.compile(r",\s*(?=[A-Za-z0-9_.-]+=)")

IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
SHA256_RE = re.compile(r"\b[A-Fa-f0-9]{64}\b")
MD5_RE = re.compile(r"\b[A-Fa-f0-9]{32}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s\"'<>]+")

SYS_MSG_KEYS = [
    "RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "FileVersion",
    "Description", "Product", "Company", "OriginalFileName", "CommandLine",
    "CurrentDirectory", "User", "LogonGuid", "LogonId", "TerminalSessionId",
    "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentProcessId",
    "ParentImage", "ParentCommandLine", "ParentUser",
    "SourceProcessGUID", "SourceProcessId", "SourceThreadId", "SourceImage",
    "TargetProcessGUID", "TargetProcessId", "TargetImage", "GrantedAccess",
    "CallTrace", "SourceUser", "TargetUser",
    "TargetFilename", "CreationUtcTime", "TargetObject", "Details",
    "DestinationHostname", "DestinationIp", "DestinationPort", "DestinationPortName",
    "SourceIp", "SourceHostname", "SourcePort", "Protocol", "Initiated",
    "QueryName", "QueryStatus", "QueryResults", "PipeName", "ImageLoaded",
    "Signed", "Signature",
]
SYS_MSG_RE = re.compile(
    r"\b("
    + "|".join(SYS_MSG_KEYS)
    + r"):\s*(.*?)(?=\s+(?:"
    + "|".join(SYS_MSG_KEYS)
    + r"):|$)"
)

TRIAGE_COLS = [
    "row_num",
    "detected_log_source",
    "timestamp",
    "host",
    "user",
    "src_ip",
    "dst_ip",
    "process",
    "parent_process",
    "target_process",
    "command_line",
    "action",
    "severity",
    "rule_or_event",
    "url_or_domain_or_subj",
    "file_or_object",
    "indicator",
]

FIELD_ALIASES = {
    "timestamp": [
        "timestamp", "@timestamp", "time", "date-time", "eventtime",
        "utc_time", "created_at", "syslog_timestamp", "devtime",
        "data_timestamp",
    ],
    "host": [
        "host", "hostname", "computer", "computername", "devname",
        "device_name", "agent_hostname", "endpoint_name", "syslog_host",
        "server-hostname", "data_host", "data_listenername",
    ],
    "user": [
        "user", "username", "user_name", "account_name", "actor",
        "initiator", "recipient-address", "recipient_address", "usrname",
        "src_user", "source_user",
    ],
    "src_ip": [
        "src_ip", "srcip", "source_ip", "client_ip", "clientip", "src",
        "c-ip", "ip_address", "remote_ip", "client-ip", "data_clientaddr",
    ],
    "dst_ip": [
        "dst_ip", "dstip", "dest_ip", "destination_ip", "server-ip",
        "dst", "target_ip", "remote_addr", "data_backendaddr",
    ],
    "process": [
        "process", "process_name", "image", "source_image", "app_name",
        "executable", "processpath", "leef_product",
    ],
    "parent_process": [
        "parent_process", "parent_image", "parentprocessname",
        "parent_command_line",
    ],
    "target_process": [
        "target_process", "target_image", "targetprocessname",
    ],
    "command_line": [
        "command_line", "cmdline", "commandline", "process_command_line", "cmd",
    ],
    "action": [
        "action", "verdict", "disposition", "decision", "event-id",
        "event_id", "event_action", "result", "status", "leef_event_id",
        "data_lbstatuscode", "data_backendstatuscode",
    ],
    "severity": [
        "severity", "level", "risk_level", "priority", "criticality",
        "nginx_level",
    ],
    "rule_or_event": [
        "rule_name", "rulename", "rule_id", "signature", "detection_name",
        "eventid", "eventtype", "policy_name", "operation", "source",
        "type", "data_routingrulesmatchedrule",
    ],
    "url_or_domain_or_subj": [
        "url", "request_url", "requesturl", "uri", "uri_path", "request",
        "qname", "domain", "r-dns", "message-subject", "message_subject",
        "subject", "data_request",
    ],
    "file_or_object": [
        "file_name", "filename", "file_path", "filepath", "target_filename",
        "object_name", "target_object", "agentlogfile",
    ],
    "indicator": [
        "sha256", "file_hash", "md5", "hashes", "ipaddr",
        "sender-address", "sender_address", "cve", "ioc",
        "http_user_agent", "http_x_forwarded_for", "data_useragent",
        "data_requestid",
    ],
}


# ---------------- Helpers ----------------
def clean_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(name)).strip("_") or "UNKNOWN"


def format_col_label(col: str, max_len: int = 60) -> str:
    s = re.sub(r"\s+", " ", str(col)).strip()
    return s if len(s) <= max_len else f"{s[: max_len - 3]}..."


def looks_like_headerless_csv(df: pd.DataFrame) -> bool:
    if len(df.columns) != 1:
        return False
    col_name = str(df.columns[0]).strip()
    return len(col_name) > 80 or col_name.startswith(("{", "<")) or "LEEF:" in col_name


def read_csv_safely(uploaded_file) -> pd.DataFrame:
    raw_bytes = uploaded_file.getvalue()
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            text = raw_bytes.decode(enc)
            return pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False)
        except Exception:
            try:
                text = raw_bytes.decode(enc, errors="replace")
                return pd.read_csv(
                    io.StringIO(text),
                    engine="python",
                    quoting=csv.QUOTE_MINIMAL,
                    dtype=str,
                    keep_default_na=False,
                )
            except Exception:
                continue
    return pd.DataFrame(
        {"raw_event": raw_bytes.decode("latin-1", errors="replace").splitlines()}
    )


def detect_raw_column(df: pd.DataFrame) -> str:
    for cand in ["raw_event", "payload", "raw", "message", "event", "log", "raw_log"]:
        for c in df.columns:
            if c.lower() == cand:
                return c
    avg_lens = {
        c: df[c].astype(str).str.len().mean() if len(df) else 0
        for c in df.columns
    }
    return max(avg_lens, key=avg_lens.get)


def flatten_dict(d: dict, prefix: str = "", sep: str = "_") -> dict:
    out: dict = {}
    for k, v in d.items():
        key = f"{prefix}{sep}{k}".lower() if prefix else str(k).lower()
        if isinstance(v, dict):
            out.update(flatten_dict(v, key, sep=sep))
        elif isinstance(v, list):
            out[key] = " | ".join(str(x) for x in v)
        else:
            out[key] = v
    return out


def first_present(flat_lower: dict, aliases: list[str]):
    for a in aliases:
        v = flat_lower.get(a.lower())
        if v is not None and str(v).strip() not in ("", "None", "nan", "-"):
            return v
    return None


def detect_kv_delimiter(body: str) -> str | None:
    if "\t" in body and "=" in body:
        return "\t"
    if "|" in body and len(re.findall(r"[A-Za-z0-9_.-]+=", body)) >= 2:
        return "|"
    if "," in body and len(re.findall(r"[A-Za-z0-9_.-]+=", body)) >= 3:
        return ","
    return None


def parse_kv_tokens(body: str) -> dict:
    """Parse key=value tokens across Tab, Pipe, Comma, or Space-delimited QRadar/LEEF logs."""
    fields: dict = {}
    delim = detect_kv_delimiter(body)

    if delim == ",":
        tokens = KV_COMMA_SPLIT_RE.split(body)
    elif delim:
        tokens = body.split(delim)
    else:
        matches = list(KV_SPACE_RE.finditer(body))
        if len(matches) >= 3:
            for m in matches:
                k = m.group(1).strip().lower()
                v = m.group(2).strip()
                if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                    v = v[1:-1]
                if k in fields and fields[k] != v and v != "":
                    fields[f"{k}_extra"] = v
                elif k not in fields or v != "":
                    fields[k] = v
            return fields
        return {}

    extras = []
    for tok in tokens:
        tok = tok.strip()
        if not tok:
            continue
        if "=" in tok:
            k, v = tok.split("=", 1)
            k = k.strip().lower()
            v = v.strip()
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                v = v[1:-1]
            if k in fields and fields[k] != v and v != "":
                fields[f"{k}_extra"] = v
            elif k not in fields or v != "":
                fields[k] = v
        else:
            extras.append(tok)

    if extras:
        fields["unparsed_tokens"] = " | ".join(extras)
    return fields


def extract_iocs(text: str) -> dict:
    out: dict = {}
    sha256s = list(dict.fromkeys(SHA256_RE.findall(text)))
    md5s = list(dict.fromkeys(MD5_RE.findall(text)))
    ips = list(dict.fromkeys(IPV4_RE.findall(text)))
    emails = list(dict.fromkeys(EMAIL_RE.findall(text)))
    cves = list(dict.fromkeys(m.upper() for m in CVE_RE.findall(text)))
    urls = list(dict.fromkeys(URL_RE.findall(text)))
    if sha256s:
        out["ioc_sha256"] = ", ".join(sha256s[:10])
    if md5s:
        out["ioc_md5"] = ", ".join(md5s[:10])
    if ips:
        out["ioc_ips"] = ", ".join(ips[:20])
    if emails:
        out["ioc_emails"] = ", ".join(emails[:15])
    if cves:
        out["ioc_cves"] = ", ".join(cves[:15])
    if urls:
        out["ioc_urls"] = ", ".join(urls[:10])
    return out


def extract_windows_details(msg: str) -> dict:
    out: dict = {}
    if not msg:
        return out
    for m in SYS_MSG_RE.finditer(msg):
        k, v = f"win_{m.group(1)}", m.group(2).strip()
        if v and v != "-":
            out[k] = v

    sec_patterns = {
        "win_AccountName": r"Account Name:\s*([^\r\n]+?)(?:\s{2,}|Account Domain:|$)",
        "win_AccountDomain": r"Account Domain:\s*([^\r\n]+?)(?:\s{2,}|Logon ID:|$)",
        "win_LogonId": r"Logon ID:\s*(0x[0-9a-fA-F]+)",
        "win_ObjectName": r"Object Name:\s*([^\r\n]+?)(?:\s{2,}|Handle ID:|$)",
        "win_ObjectType": r"Object Type:\s*([^\r\n]+?)(?:\s{2,}|Object Name:|$)",
        "win_ProcessName": r"Process Name:\s*([^\r\n]+?)(?:\s{2,}|Access Request|$)",
        "win_ProcessId": r"Process ID:\s*(0x[0-9a-fA-F]+|\d+)",
        "win_IpAddress": r"Source Network Address:\s*([^\s]+)|Ip Address:\s*([^\s]+)",
    }
    for k, pat in sec_patterns.items():
        m = re.search(pat, msg)
        if m and k not in out:
            val = next((g for g in m.groups() if g), "").strip()
            if val and val != "-":
                out[k] = val
    return out


def extract_exchange_details(d: dict) -> dict:
    out: dict = {}
    custom = d.get("custom-data") or d.get("custom_data") or ""
    if custom:
        for item in str(custom).split(";"):
            if "=" in item:
                k, v = item.split("=", 1)
                k = re.sub(r"^[A-Za-z0-9]+:", "", k.strip()).lower()
                v = v.strip()
                if v:
                    out[f"exch_{k}"] = v
    msg_info = d.get("message-info") or d.get("message_info") or ""
    if msg_info:
        agents = re.findall(r"([A-Za-z0-9_-]+ Agent)=([0-9.]+)", str(msg_info))
        if agents:
            out["exch_agents"] = ", ".join(f"{a}({t})" for a, t in agents)

    sender = (
        d.get("sender-address")
        or d.get("sender_address")
        or d.get("from")
        or out.get("exch_originalfromaddress")
    )
    recipient = (
        d.get("recipient-address")
        or d.get("recipient_address")
        or d.get("to")
        or d.get("related-recipient-address")
    )
    subject = (
        d.get("message-subject")
        or d.get("message_subject")
        or d.get("subject")
    )
    if sender:
        out["sender"] = sender
    if recipient:
        out["recipient"] = recipient
    if subject:
        out["subject"] = subject
    return out


def classify_and_normalize_flat(flat: dict, source_hint: str, raw_text: str) -> tuple[str, dict, dict]:
    flat_lower = {str(k).lower(): v for k, v in flat.items()}
    blob = (source_hint + " " + " ".join(f"{k}={v}" for k, v in list(flat_lower.items())[:80])).lower()

    if (
        "oraclecloud" in blob
        or "oracle_compartmentid" in flat_lower
        or "data_lbstatuscode" in flat_lower
        or ("waf" in blob and "oracle" in blob)
    ):
        src = "OCI_WAF_LB"
    elif any(t in blob for t in ["dlp", "data_loss", "classification", "quarantine", "match_count", "sensitive_type"]):
        src = "DLP"
    elif any(t in blob for t in ["crowdstrike", "falcon", "cortex", "xdr", "sentinelone", "defender_edr", "detectname", "mitre"]):
        src = "EDR"
    elif any(t in blob for t in ["signin", "sign-in", "entra", "aad", "conditionalaccess", "4624", "4625", "4720", "4732", "okta", "ping", "mfa"]):
        src = "IAM_Auth"
    elif any(t in blob for t in ["vpn", "anyconnect", "globalprotect", "forticlient", "nac", "radius", "tunnel"]):
        src = "VPN_NAC"
    elif any(t in blob for t in ["cyberark", "beyondtrust", "pam", "vault", "privileged"]):
        src = "PAM"
    elif any(t in blob for t in ["nginx", "uri_path", "request_time", "upstream_response_time"]):
        src = "Nginx_Access"
    elif any(t in blob for t in ["waf", "imperva", "incapsula", "modsecurity", "requesturl", "ruleid"]):
        src = "WAF"
    elif any(t in blob for t in ["proxy", "zscaler", "bluecoat", "squid", "r-dns", "cs-uri"]):
        src = "Proxy"
    elif any(t in blob for t in ["nessus", "tenable", "qualys", "cve-", "cvss", "plugin_id"]):
        src = "Vuln_Scanner"
    elif "devid" in flat_lower or "devname" in flat_lower:
        subtype = flat_lower.get("subtype") or flat_lower.get("type") or "log"
        src = f"FortiGate_{subtype}"
    else:
        src = "JSON_or_KV"

    norm = {col: first_present(flat_lower, aliases) for col, aliases in FIELD_ALIASES.items()}

    for ip_key in ("src_ip", "dst_ip"):
        val = norm.get(ip_key)
        if isinstance(val, str) and ":" in val and val.count(":") == 1:
            norm[ip_key] = val.split(":", 1)[0]

    iocs = extract_iocs(raw_text)
    if not norm.get("indicator"):
        norm["indicator"] = (
            iocs.get("ioc_sha256")
            or iocs.get("ioc_md5")
            or iocs.get("ioc_cves")
            or iocs.get("ioc_ips")
        )
    return clean_name(src), norm, {**flat, **iocs}


def parse_event(raw_val, source_hint: str = "") -> tuple[str, dict, dict]:
    s = "" if raw_val is None else str(raw_val).strip()
    if not s:
        return "EMPTY", {}, {}

    fields: dict = {}
    body = s

    if s.startswith("{") and s.endswith("}"):
        try:
            obj = json.loads(s)
            flat = flatten_dict(obj)
            return classify_and_normalize_flat(flat, source_hint, s)
        except Exception:
            pass

    m_std = SYSLOG_STD_RE.match(s)
    if m_std:
        fields["syslog_priority"] = m_std.group(1)
        fields["syslog_timestamp"] = m_std.group(2)
        fields["syslog_host"] = m_std.group(3)
        body = m_std.group(4)
    else:
        m_pri = SYSLOG_PRI_RE.match(s)
        if m_pri:
            fields["syslog_priority"] = m_pri.group(1)
            body = m_pri.group(2).strip()

    m_leef = LEEF_HDR_RE.match(body)
    if m_leef:
        fields["leef_version"] = m_leef.group(1)
        fields["leef_vendor"] = m_leef.group(2)
        fields["leef_product"] = m_leef.group(3)
        fields["leef_product_version"] = m_leef.group(4)
        fields["leef_event_id"] = m_leef.group(5)
        body = m_leef.group(6)

    m_ng_err = NGINX_ERR_RE.search(body)
    if m_ng_err:
        fields["nginx_level"] = m_ng_err.group(1)
        fields["nginx_pid_tid"] = m_ng_err.group(2)
        if m_ng_err.group(3):
            fields["nginx_conn_id"] = m_ng_err.group(3)
        msg = m_ng_err.group(4).strip()
        fields["nginx_message"] = msg
        ip_m = re.search(r"\bclient\s+(\d{1,3}(?:\.\d{1,3}){3})\b", msg)
        if ip_m:
            fields["nginx_client_ip"] = ip_m.group(1)
        iocs = extract_iocs(s)
        fields.update(iocs)
        norm = {
            "timestamp": fields.get("syslog_timestamp"),
            "host": fields.get("syslog_host"),
            "src_ip": fields.get("nginx_client_ip"),
            "process": "nginx",
            "severity": fields.get("nginx_level"),
            "url_or_domain_or_subj": msg[:500],
            "indicator": iocs.get("ioc_ips"),
        }
        return "Nginx_Error", norm, fields

    kv_fields = parse_kv_tokens(body)
    if kv_fields:
        for k, v in kv_fields.items():
            fields[f"{k}_extra" if k in fields and fields[k] != v and v != "" else k] = v

        agent = str(fields.get("agentdevice") or fields.get("leef_product") or "")
        if "microsoftexchange" in agent.lower() or "msgtrk" in str(fields.get("agentlogformat", "")).lower():
            exch = extract_exchange_details(fields)
            fields.update(exch)
            norm = {
                "timestamp": fields.get("date-time") or fields.get("date_time") or fields.get("syslog_timestamp"),
                "host": fields.get("syslog_host") or fields.get("server-hostname") or fields.get("server_hostname"),
                "user": exch.get("recipient"),
                "src_ip": fields.get("client-ip") or fields.get("client_ip"),
                "dst_ip": fields.get("server-ip") or fields.get("server_ip"),
                "action": fields.get("event-id") or fields.get("event_id"),
                "rule_or_event": fields.get("source"),
                "url_or_domain_or_subj": exch.get("subject"),
                "file_or_object": fields.get("agentlogfile"),
                "indicator": exch.get("sender") or fields.get("return-path"),
            }
            return "Exchange_Mail", norm, {**fields, **extract_iocs(s)}

        if "windowslog" in agent.lower() or "eventid" in fields:
            msg = fields.get("message", "")
            win = extract_windows_details(msg)
            fields.update(win)
            src_name = f"Windows_{fields.get('agentlogfile', 'Log')}"
            norm = {
                "timestamp": win.get("win_UtcTime") or fields.get("syslog_timestamp"),
                "host": fields.get("computer") or fields.get("syslog_host"),
                "user": (
                    win.get("win_SourceUser")
                    or win.get("win_AccountName")
                    or win.get("win_User")
                    or fields.get("user")
                ),
                "src_ip": win.get("win_SourceIp") or win.get("win_IpAddress"),
                "dst_ip": win.get("win_DestinationIp"),
                "process": win.get("win_SourceImage") or win.get("win_Image") or win.get("win_ProcessName"),
                "parent_process": win.get("win_ParentImage"),
                "target_process": win.get("win_TargetImage"),
                "command_line": win.get("win_CommandLine") or win.get("win_ParentCommandLine"),
                "action": fields.get("keywords") or fields.get("level"),
                "severity": fields.get("level"),
                "rule_or_event": f"EID_{fields.get('eventid', '')} {win.get('win_RuleName', '')}".strip(),
                "url_or_domain_or_subj": win.get("win_QueryName"),
                "file_or_object": (
                    win.get("win_TargetFilename")
                    or win.get("win_ObjectName")
                    or win.get("win_TargetObject")
                ),
                "indicator": win.get("win_Hashes"),
            }
            return clean_name(src_name), norm, {**fields, **extract_iocs(s)}

        return classify_and_normalize_flat(fields, source_hint, s)

    m_svc = re.match(r"^([A-Za-z0-9_.-]+)(?:\[(\d+)\])?:\s*(.*)$", body)
    if m_svc:
        fields["linux_service"] = m_svc.group(1)
        if m_svc.group(2):
            fields["linux_pid"] = m_svc.group(2)
        msg = m_svc.group(3)
        fields["linux_message"] = msg
        ip_m = re.search(r"\b(?:from|rhost=)(\d{1,3}(?:\.\d{1,3}){3})\b", msg)
        if ip_m:
            fields["linux_src_ip"] = ip_m.group(1)
        user_m = re.search(r"\b(?:user|for invalid user|for)\s+([A-Za-z0-9_.-]+)\b", msg)
        if user_m:
            fields["linux_user"] = user_m.group(1)
        cmd_m = re.search(r"COMMAND=(.+)$", msg)
        if cmd_m:
            fields["linux_sudo_cmd"] = cmd_m.group(1).strip()

    iocs = extract_iocs(s)
    fields.update(iocs)
    norm = {
        "timestamp": fields.get("syslog_timestamp"),
        "host": fields.get("syslog_host"),
        "user": fields.get("linux_user"),
        "src_ip": fields.get("linux_src_ip"),
        "process": fields.get("linux_service"),
        "command_line": fields.get("linux_sudo_cmd"),
        "url_or_domain_or_subj": fields.get("linux_message") or body[:500],
        "indicator": iocs.get("ioc_sha256") or iocs.get("ioc_ips") or iocs.get("ioc_urls"),
    }
    return "Linux_or_Raw", norm, fields


def sanitize_sheet_name(name: str, existing: set[str]) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name)[:31] or "Sheet"
    cand, i = clean, 1
    while cand in existing:
        suffix = f"_{i}"
        cand = f"{clean[:31 - len(suffix)]}{suffix}"
        i += 1
    existing.add(cand)
    return cand


def cap_excel_cells(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    for col in out.columns:
        if out[col].dtype == object:
            out[col] = out[col].apply(
                lambda v: v[:32764] + "..." if isinstance(v, str) and len(v) > 32767 else v
            )
    return out


# ---------------- UI ----------------
st.title("🛡️ Universal SOC Multi-Source Log Parser")
st.caption(
    "Parses CSVs with raw QRadar/LEEF payloads (tab, pipe, comma, space, JSON, syslog) "
    "across Nginx, OCI WAF/LB, Exchange, Windows/Sysmon, EDR, DLP, WAF, Proxy, Firewall, IAM, VPN, PAM, and Linux."
)

uploaded = st.file_uploader("Upload raw CSV", type=["csv"])
if uploaded:
    df_in = read_csv_safely(uploaded)
    headerless = looks_like_headerless_csv(df_in)
    if headerless:
        st.warning(
            "This CSV appears to have no header row, so row 1 is being used as the column name. "
            "It will still parse—the first row is just preserved in the selector label."
        )

    default_raw = detect_raw_column(df_in)
    cols = list(df_in.columns)

    c1, c2, c3 = st.columns([2, 2, 1])
    with c1:
        raw_col = st.selectbox(
            "Raw payload column",
            cols,
            index=cols.index(default_raw),
            format_func=format_col_label,
        )
    with c2:
        hint_opts = ["<None>"] + cols
        hint_col = st.selectbox(
            "Optional source_type / log_source hint column",
            hint_opts,
            format_func=lambda c: c if c == "<None>" else format_col_label(c),
        )
    with c3:
        include_raw = st.checkbox("Include raw_data on every row", value=True)

    if st.button("Parse All Log Sources", type="primary"):
        grouped: dict[str, list[dict]] = {}
        norm_rows: list[dict] = []
        counts = Counter()

        # If headerless, include the column name itself as row 1 so no event is lost
        rows_to_parse = []
        if headerless:
            rows_to_parse.append((raw_col, ""))
        for _, r in df_in.iterrows():
            hint = str(r[hint_col]) if hint_col != "<None>" else ""
            rows_to_parse.append((r[raw_col], hint))

        for idx, (raw_val, hint) in enumerate(rows_to_parse):
            raw_str = "" if raw_val is None else str(raw_val)
            src, norm, detail = parse_event(raw_val, source_hint=hint)

            base_norm = {"row_num": idx + 1, "detected_log_source": src, **norm}
            if include_raw:
                base_norm["raw_data"] = raw_str
            norm_rows.append(base_norm)
            counts[src] += 1

            row_out = {col: base_norm.get(col) for col in TRIAGE_COLS}
            for k, v in detail.items():
                if k not in row_out:
                    row_out[k] = v
            if include_raw:
                row_out["raw_data"] = raw_str
            grouped.setdefault(src, []).append(row_out)

        st.subheader("Detected Log Sources")
        summary_df = pd.DataFrame(
            [{"log_source": k, "events": v} for k, v in counts.most_common()]
        )
        st.dataframe(summary_df, use_container_width=True)

        norm_df = pd.DataFrame(norm_rows)

        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "Normalized_Summary.csv",
                norm_df.to_csv(index=False, encoding="utf-8-sig"),
            )
            for src, rows in grouped.items():
                src_df = pd.DataFrame(rows).dropna(axis=1, how="all")
                zf.writestr(
                    f"{src}_parsed.csv",
                    src_df.to_csv(index=False, encoding="utf-8-sig"),
                )
        zip_buf.seek(0)

        xlsx_buf = io.BytesIO()
        used_sheets: set[str] = set()
        with pd.ExcelWriter(xlsx_buf, engine="openpyxl") as writer:
            summary_df.to_excel(
                writer,
                sheet_name=sanitize_sheet_name("Summary", used_sheets),
                index=False,
            )
            cap_excel_cells(norm_df).to_excel(
                writer,
                sheet_name=sanitize_sheet_name("Normalized", used_sheets),
                index=False,
            )
            for src, rows in grouped.items():
                src_df = cap_excel_cells(pd.DataFrame(rows).dropna(axis=1, how="all"))
                src_df.to_excel(
                    writer,
                    sheet_name=sanitize_sheet_name(src, used_sheets),
                    index=False,
                )
        xlsx_buf.seek(0)

        d1, d2 = st.columns(2)
        with d1:
            st.download_button(
                "📦 Download All Sources (ZIP of CSVs)",
                data=zip_buf,
                file_name="soc_parsed_sources.zip",
                mime="application/zip",
                use_container_width=True,
            )
        with d2:
            st.download_button(
                "📊 Download Workbook (.xlsx)",
                data=xlsx_buf,
                file_name="soc_parsed_sources.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                use_container_width=True,
            )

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
