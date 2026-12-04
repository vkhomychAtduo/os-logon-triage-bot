#!/usr/bin/env python3
"""
Duo Windows Logon / OS Logon support escalation auto-triage.

Fetches ZTCE Backlog tickets, checks each against the Required Information
Checklist, and either moves them to Selected for Development or posts a
comment requesting missing items and moves them to Pending External.

State is persisted in triage_state.json (committed to repo or via GitHub
Actions cache) to avoid re-processing tickets across runs.
"""

import json
import os
import sys
import re
import datetime
from pathlib import Path

import requests
import boto3

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

JIRA_BASE = "https://cisco-sbg.atlassian.net"
JIRA_EMAIL = os.environ["JIRA_EMAIL"]
JIRA_TOKEN = os.environ["JIRA_API_TOKEN"]
JIRA_AUTH = (JIRA_EMAIL, JIRA_TOKEN)

AWS_REGION = os.environ.get("AWS_REGION", "eu-west-1")
BEDROCK_MODEL = "eu.anthropic.claude-haiku-4-5-20251001-v1:0"

STATE_FILE = Path("triage_state.json")

JQL = (
    "project = ZTCE "
    "AND labels = os_logon_support_escalation "
    "AND status = Backlog ORDER BY created ASC"
)

# Shared checklist items (same for both Windows and Mac)
CHECKLIST_COMMON = [
    ("Akey", r"(?i)(akey|admin\s*key|application\s*key|DA[A-Z0-9]{16,})"),
    ("Integration type", r"(?i)(rdp|local\s*logon|uac|password|smart\s*card|fido2|passwordless|integration\s*type|mac\s*logon|maclogon|screen\s*saver|screensaver)"),
    ("Ikey", r"(?i)(ikey|integration\s*key|DI[A-Z0-9]{16,})"),
    ("Duo version", r"(?i)(duo.*version|version.*duo|\d+\.\d+\.\d+)"),
    ("OS / infrastructure versions", r"(?i)(windows\s*(10|11|server|\d{4})|server\s*20\d{2}|22h2|21h2|build\s*\d{5}|mac\s*os|macos|ventura|sonoma|sequoia|monterey|os\s*x|\d{2}\.\d+)"),
    ("Date/Time of issue", r"(?i)(\d{4}-\d{2}-\d{2}|\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}|yesterday|last\s*(week|month|monday|tuesday|wednesday|thursday|friday))"),
    ("Impacted usernames", r"(?i)(username|upn|user[:\s]+\w+@|affected\s*user|impacted\s*user)"),
    ("Steps to reproduce", r"(?i)(steps?\s*to\s*(repro|reproduce)|how\s*to\s*repro|reproduction\s*steps?)"),
    ("Troubleshooting already taken", r"(?i)(troubleshoot|already\s*tried|steps?\s*taken|attempted|we\s*(tried|checked|verified))"),
]

CHECKLIST_WINDOWS = CHECKLIST_COMMON + [
    ("WinLogon diagnostic ZIP", r"(?i)(winlogon.?diag|support\s*script|\.zip|diagnostic\s*(bundle|zip|log)|DuoSupport)"),
]

CHECKLIST_MAC = CHECKLIST_COMMON + [
    ("maclogon.log", r"(?i)(maclogon\.log|mac\s*logon\s*log|duo.*mac.*log|mac.*duo.*log|\/Library\/Logs\/Duo|unified\s*log|syslog)"),
]

# Patterns to detect whether a ticket is Mac or Windows
MAC_PATTERN = r"(?i)(mac\s*logon|maclogon|macos|mac\s*os|os\s*x|ventura|sonoma|sequoia|monterey|darwin|macintosh|apple\s*mac)"
WIN_PATTERN = r"(?i)(win\s*logon|winlogon|windows|rdp|win\s*(10|11)|server\s*20\d{2})"


def detect_platform(ticket: dict) -> str:
    """Return 'mac', 'windows', or 'unknown' based on ticket text."""
    text = extract_text(ticket)
    is_mac = bool(re.search(MAC_PATTERN, text))
    is_win = bool(re.search(WIN_PATTERN, text))
    if is_mac and not is_win:
        return "mac"
    if is_win and not is_mac:
        return "windows"
    # Check labels as tiebreaker
    labels = ticket["fields"].get("labels") or []
    if any("mac" in l.lower() for l in labels):
        return "mac"
    if any("win" in l.lower() for l in labels):
        return "windows"
    return "windows"  # default to Windows for this queue

SKIP_COMMENT_WINDOW_DAYS = 7


# ---------------------------------------------------------------------------
# State helpers
# ---------------------------------------------------------------------------

def load_state() -> dict:
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text())
    return {"processed_ids": []}


def save_state(state: dict):
    STATE_FILE.write_text(json.dumps(state, indent=2))


# ---------------------------------------------------------------------------
# Jira helpers
# ---------------------------------------------------------------------------

def jira_get(path: str, params: dict = None) -> dict:
    r = requests.get(f"{JIRA_BASE}{path}", auth=JIRA_AUTH, params=params)
    r.raise_for_status()
    return r.json()


def jira_post(path: str, body: dict) -> dict:
    r = requests.post(
        f"{JIRA_BASE}{path}",
        auth=JIRA_AUTH,
        headers={"Content-Type": "application/json"},
        json=body,
    )
    r.raise_for_status()
    return r.json() if r.content else {}


def jira_put(path: str, body: dict) -> dict:
    r = requests.put(
        f"{JIRA_BASE}{path}",
        auth=JIRA_AUTH,
        headers={"Content-Type": "application/json"},
        json=body,
    )
    r.raise_for_status()
    return r.json() if r.content else {}


def verify_jira_auth():
    """Fail loudly if the Jira credentials are invalid or can't see ZTCE.

    An expired/revoked API token can still make /search/jql return HTTP 200
    with zero issues, so the job would "succeed" while triaging nothing.
    """
    r = requests.get(f"{JIRA_BASE}/rest/api/3/myself", auth=JIRA_AUTH)
    if r.status_code != 200:
        sys.exit(
            f"[FATAL] Jira auth check failed: GET /rest/api/3/myself returned "
            f"{r.status_code}: {r.text[:500]}\n"
            f"Regenerate the API token and update the JIRA_API_TOKEN secret."
        )
    me = r.json()
    if not me.get("accountId") or not me.get("active", False):
        sys.exit(
            f"[FATAL] Jira auth check failed: /myself returned no active user "
            f"(accountId={me.get('accountId')!r}, active={me.get('active')!r}, "
            f"accountType={me.get('accountType')!r})."
        )
    print(f"Authenticated to Jira as {me.get('displayName')} ({me['accountId']})")

    r = requests.get(f"{JIRA_BASE}/rest/api/3/project/ZTCE", auth=JIRA_AUTH)
    if r.status_code != 200:
        sys.exit(
            f"[FATAL] Authenticated user cannot access project ZTCE: "
            f"GET /rest/api/3/project/ZTCE returned {r.status_code}: {r.text[:500]}"
        )


def fetch_backlog_tickets() -> list[dict]:
    tickets = []
    page_size = 50
    fields = ["summary", "description", "comment", "assignee", "reporter",
              "status", "labels", "priority", "created", "updated", "attachment"]
    next_page_token = None

    while True:
        body = {"jql": JQL, "maxResults": page_size, "fields": fields}
        if next_page_token:
            body["nextPageToken"] = next_page_token

        r = requests.post(
            f"{JIRA_BASE}/rest/api/3/search/jql",
            auth=JIRA_AUTH,
            headers={"Content-Type": "application/json"},
            json=body,
        )
        if not r.ok:
            print(f"  [ERROR] Jira search failed {r.status_code}: {r.text}")
            r.raise_for_status()
        data = r.json()
        issues = data.get("issues", [])
        tickets.extend(issues)
        next_page_token = data.get("nextPageToken")
        if not next_page_token or not issues:
            break

    return tickets


def get_transitions(issue_key: str) -> dict[str, str]:
    data = jira_get(f"/rest/api/3/issue/{issue_key}/transitions")
    return {t["name"].lower(): t["id"] for t in data.get("transitions", [])}


def transition_issue(issue_key: str, transition_name: str) -> bool:
    transitions = get_transitions(issue_key)
    # Fuzzy match
    target = None
    for name, tid in transitions.items():
        if transition_name.lower() in name:
            target = tid
            break
    if not target:
        print(f"  [WARN] Transition '{transition_name}' not found for {issue_key}. Available: {list(transitions.keys())}")
        return False
    jira_post(f"/rest/api/3/issue/{issue_key}/transitions", {"transition": {"id": target}})
    return True


def assign_to_reporter(issue_key: str, account_id: str):
    jira_put(f"/rest/api/3/issue/{issue_key}/assignee", {"accountId": account_id})


def post_comment(issue_key: str, reporter_id: str, reporter_name: str, missing: list[str]):
    bullet_items = [
        {
            "type": "listItem",
            "content": [{"type": "paragraph", "content": [{"type": "text", "text": item}]}],
        }
        for item in missing
    ]
    body = {
        "version": 1,
        "type": "doc",
        "content": [
            {
                "type": "paragraph",
                "content": [
                    {"type": "text", "text": "Hello "},
                    {"type": "mention", "attrs": {"id": reporter_id, "text": f"@{reporter_name}"}},
                    {"type": "text", "text": ","},
                ],
            },
            {
                "type": "paragraph",
                "content": [
                    {
                        "type": "text",
                        "text": "Could you please provide the following information that is necessary for us to begin the investigation of this issue?",
                    }
                ],
            },
            {"type": "paragraph", "content": [{"type": "text", "text": "Missing items:"}]},
            {"type": "bulletList", "content": bullet_items},
            {
                "type": "paragraph",
                "content": [
                    {
                        "type": "text",
                        "text": "Once this information is provided, we will be able to proceed with the investigation promptly.",
                    }
                ],
            },
            {"type": "paragraph", "content": [{"type": "text", "text": "Thank you for your cooperation."}]},
        ],
    }
    jira_post(f"/rest/api/3/issue/{issue_key}/comment", {"body": body})


# ---------------------------------------------------------------------------
# Checklist logic
# ---------------------------------------------------------------------------

def extract_text(ticket: dict) -> str:
    """Concatenate all searchable text from the ticket."""
    parts = []

    desc = ticket["fields"].get("description") or {}
    parts.append(adf_to_text(desc))

    for comment in (ticket["fields"].get("comment") or {}).get("comments", []):
        parts.append(adf_to_text(comment.get("body") or {}))

    # Attachment filenames
    for att in ticket["fields"].get("attachment") or []:
        parts.append(att.get("filename", ""))

    # Custom fields
    for key, val in ticket["fields"].items():
        if key.startswith("customfield_") and isinstance(val, str):
            parts.append(val)

    return "\n".join(parts)


def adf_to_text(node: dict) -> str:
    """Recursively extract plain text from an ADF node."""
    if not node:
        return ""
    text = node.get("text", "")
    for child in node.get("content", []):
        text += " " + adf_to_text(child)
    return text


def check_missing(ticket: dict) -> list[str]:
    text = extract_text(ticket)
    platform = detect_platform(ticket)
    checklist = CHECKLIST_MAC if platform == "mac" else CHECKLIST_WINDOWS
    missing = []
    for label, pattern in checklist:
        if not re.search(pattern, text):
            missing.append(label)
    return missing


def has_recent_triage_comment(ticket: dict) -> bool:
    """Return True if a triage comment was posted within the skip window."""
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=SKIP_COMMENT_WINDOW_DAYS)
    for comment in (ticket["fields"].get("comment") or {}).get("comments", []):
        created_str = comment.get("created", "")
        try:
            created = datetime.datetime.fromisoformat(created_str.replace("Z", "+00:00"))
        except ValueError:
            continue
        body_text = adf_to_text(comment.get("body") or {})
        if created > cutoff and "missing items" in body_text.lower():
            return True
    return False


# ---------------------------------------------------------------------------
# Bedrock / Claude helper (used for ambiguous checklist items)
# ---------------------------------------------------------------------------

def bedrock_client():
    return boto3.client("bedrock-runtime", region_name=AWS_REGION)


def claude_check_missing(text: str, platform: str = "windows") -> list[str]:
    """
    Ask Claude via Bedrock to identify missing checklist items.
    Used as a fallback for tickets where regex is uncertain.
    """
    client = bedrock_client()

    if platform == "mac":
        log_item = "8. maclogon.log (attached log file or mention of /Library/Logs/Duo, unified log, or maclogon.log)"
        product = "Duo Mac Logon"
    else:
        log_item = "8. WinLogon diagnostic ZIP (attachment or mention of Winlogon-Diag / support script / DuoSupport.zip)"
        product = "Duo Windows Logon"

    prompt = f"""You are triaging a {product} support escalation ticket.

Below is the full ticket text. Identify which of the following 10 required items are MISSING.
Return ONLY a JSON array of missing item names, e.g. ["Akey", "Steps to reproduce"].
If all items are present, return an empty array [].

Required items:
1. Akey (Admin API key matching DA...)
2. Integration type (RDP, Local logon, UAC, Password, Smart Card, FIDO2, Mac Logon, Screensaver, etc.)
3. Ikey (Integration key matching DI...)
4. Duo version (e.g. 5.2.1)
5. OS / infrastructure versions (Windows/macOS version and build)
6. Date/Time of issue
7. Impacted usernames (at least one username or UPN)
{log_item}
9. Steps to reproduce
10. Troubleshooting steps already taken

Ticket text:
---
{text[:6000]}
---

Return only the JSON array, nothing else."""

    response = client.invoke_model(
        modelId=BEDROCK_MODEL,
        body=json.dumps({
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": 512,
            "messages": [{"role": "user", "content": prompt}],
        }),
        contentType="application/json",
        accept="application/json",
    )
    result = json.loads(response["body"].read())
    raw = result["content"][0]["text"].strip()
    return json.loads(raw)


# ---------------------------------------------------------------------------
# Main triage loop
# ---------------------------------------------------------------------------

def triage():
    state = load_state()
    processed_ids: set = set(state.get("processed_ids", []))

    verify_jira_auth()

    print("Fetching backlog tickets...")
    tickets = fetch_backlog_tickets()
    print(f"JQL returned {len(tickets)} ticket(s): {[t['key'] for t in tickets]}")
    print(f"Already processed: {sorted(processed_ids)}")
    new_tickets = [t for t in tickets if t["key"] not in processed_ids]
    recheck_tickets = [t for t in tickets if t["key"] in processed_ids]

    if not new_tickets and not recheck_tickets:
        print("No new backlog tickets found — JQL returned 0 results.")
        save_state(state)
        return

    if not new_tickets:
        print(f"No new tickets — {len(recheck_tickets)} already-processed ticket(s) still in Backlog, re-checking.")

    if new_tickets:
        print(f"Found {len(new_tickets)} new ticket(s) to triage.")

    moved_to_dev = []
    moved_to_pending = []
    moved_to_ready = []
    skipped = []
    errors = []

    # Re-check already-processed tickets still stuck in Backlog
    for ticket in recheck_tickets:
        key = ticket["key"]
        summary = ticket["fields"].get("summary", "")
        print(f"\nRe-checking {key}: {summary}")
        try:
            platform = detect_platform(ticket)
            missing_regex = check_missing(ticket)
            if len(missing_regex) <= 3:
                text = extract_text(ticket)
                try:
                    missing = claude_check_missing(text, platform)
                except Exception as e:
                    print(f"  [WARN] Bedrock call failed, using regex results: {e}")
                    missing = missing_regex
            else:
                missing = missing_regex

            if not missing:
                print(f"  Now complete — moving to Selected for Development.")
                ok = transition_issue(key, "selected for development")
                if ok:
                    moved_to_ready.append(key)
            else:
                print(f"  Still missing: {', '.join(missing)} — leaving in Backlog.")
        except Exception as e:
            print(f"  [ERROR] Failed to re-check {key}: {e}")
            errors.append(key)

    for ticket in new_tickets:
        key = ticket["key"]
        summary = ticket["fields"].get("summary", "")
        reporter = ticket["fields"].get("reporter") or {}
        reporter_id = reporter.get("accountId", "")
        reporter_name = reporter.get("displayName", "Unknown")

        print(f"\nProcessing {key}: {summary}")

        try:
            if has_recent_triage_comment(ticket):
                print(f"  Skipping — recent triage comment already exists.")
                skipped.append(key)
                processed_ids.add(key)
                continue

            # Try regex first, fall back to Claude for uncertain cases
            platform = detect_platform(ticket)
            print(f"  Detected platform: {platform}")
            missing_regex = check_missing(ticket)

            if len(missing_regex) <= 3:
                # Borderline — confirm with Claude
                text = extract_text(ticket)
                try:
                    missing = claude_check_missing(text, platform)
                except Exception as e:
                    print(f"  [WARN] Bedrock call failed, using regex results: {e}")
                    missing = missing_regex
            else:
                missing = missing_regex

            if not missing:
                print(f"  Complete — moving to Selected for Development.")
                ok = transition_issue(key, "selected for development")
                if ok:
                    moved_to_dev.append(key)
            else:
                print(f"  Missing: {', '.join(missing)}")
                print(f"  Posting comment and moving to Pending External.")
                post_comment(key, reporter_id, reporter_name, missing)
                transition_issue(key, "pending external")
                if reporter_id:
                    assign_to_reporter(key, reporter_id)
                moved_to_pending.append(key)

            processed_ids.add(key)

        except Exception as e:
            print(f"  [ERROR] Failed to process {key}: {e}")
            errors.append(key)

    # Persist state
    state["processed_ids"] = sorted(processed_ids)
    save_state(state)

    # Summary
    print("\n" + "=" * 50)
    print("## Auto-Triage Run Summary")
    print(f"Processed:                     {len(new_tickets)} new tickets")
    print(f"Moved to Selected for Dev:     {moved_to_dev or 'none'}")
    print(f"Moved to Pending External:     {moved_to_pending or 'none'}")
    print(f"Moved to Ready to Investigate: {moved_to_ready or 'none'}")
    print(f"Skipped (recent comment):      {skipped or 'none'}")
    print(f"Errors:                        {errors or 'none'}")
    print("=" * 50)

    if errors:
        sys.exit(1)


if __name__ == "__main__":
    triage()
