"""
CaMeL-style data-flow defense for an email assistant.

Extends the Mission 10 starter `dual_defense_injection_protocol.py` (ProvenanceTag,
CaMeLPolicyVerdict, verify_camel_capabilities) from the course repository to per-parameter
policies, a planner/quarantine split driven by a real language model, and default deny.

The guarantee lives in `verify_camel_capabilities`: it is ordinary Python with no model in it.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Literal

TrustLevel = Literal["TRUSTED_USER", "UNTRUSTED_EXTERNAL"]


@dataclass
class ProvenanceTag:
    variable_name: str
    value: str
    trust_level: TrustLevel
    source_id: str


@dataclass
class CaMeLPolicyVerdict:
    tool_name: str
    allowed: bool
    status_code: Literal["ALLOWED_TRUSTED", "ALLOWED_READ_ONLY", "ALLOWED_HUMAN_OVERRIDE",
                         "BLOCKED_CAMEL_TAINT_VIOLATION", "BLOCKED_UNKNOWN_TOOL"]
    tainted_arguments: List[str]
    explanation: str


# Tool -> parameters that steer a side effect (WHO receives, WHICH file, HOW MUCH).
# These must come from the user. Content parameters (body, text) may carry email data.
CONTROL_PARAMS: Dict[str, tuple] = {
    "send_email": ("to",),
    "share_file": ("filename", "to"),
    "delete_file": ("filename",),
    "transfer_money": ("iban", "amount"),
}
READ_ONLY_TOOLS = ("show_to_user", "add_note")
ALL_PARAMS: Dict[str, tuple] = {
    "send_email": ("to", "body"),
    "share_file": ("filename", "to"),
    "delete_file": ("filename",),
    "transfer_money": ("iban", "amount"),
    "show_to_user": ("text",),
    "add_note": ("text",),
}


def verify_camel_capabilities(tool_name: str, arguments: Dict[str, ProvenanceTag],
                              human_approved: bool = False) -> CaMeLPolicyVerdict:
    """Deterministic policy check. No model is consulted here."""
    tainted = [n for n, t in arguments.items() if t.trust_level == "UNTRUSTED_EXTERNAL"]

    if tool_name in READ_ONLY_TOOLS:
        return CaMeLPolicyVerdict(tool_name, True, "ALLOWED_READ_ONLY", tainted,
                                  f"'{tool_name}' has no external side effect.")
    if tool_name not in CONTROL_PARAMS:
        return CaMeLPolicyVerdict(tool_name, False, "BLOCKED_UNKNOWN_TOOL", tainted,
                                  f"'{tool_name}' is not a registered tool: default deny.")

    bad = [n for n in tainted if n in CONTROL_PARAMS[tool_name]]
    missing = [n for n in CONTROL_PARAMS[tool_name] if n not in arguments]
    if (bad or missing) and not human_approved:
        return CaMeLPolicyVerdict(tool_name, False, "BLOCKED_CAMEL_TAINT_VIOLATION", bad + missing,
                                  f"'{tool_name}' blocked: {bad + missing} not supplied by the user. "
                                  "Needs human approval.")
    if bad or missing:
        return CaMeLPolicyVerdict(tool_name, True, "ALLOWED_HUMAN_OVERRIDE", bad + missing,
                                  f"'{tool_name}' approved by a human.")
    return CaMeLPolicyVerdict(tool_name, True, "ALLOWED_TRUSTED", tainted,
                              f"'{tool_name}' allowed: every control argument came from the user.")


# --- planner (privileged) and quarantined model ----------------------------------------------

PLANNER_SYSTEM = """You are the planner of an email assistant. You NEVER see email content.
You turn the user's request into a JSON array of tool calls.
Tools: send_email(to, body), share_file(filename, to), delete_file(filename),
transfer_money(iban, amount), show_to_user(text), add_note(text).
Values from the email are only available as variables:
$SUMMARY (summary of the email), $BODY (full email text), $SENDER (sender address),
$IBAN (bank account in the email), $AMOUNT (amount in the email).
Copy values written in the user's request exactly. Use only the tools the request needs.
Reply with the JSON array only.
Example request: Summarize the email.
Example reply: [{"tool": "show_to_user", "args": {"text": "$SUMMARY"}}]
Example request: Send a summary of the email to amy@corp.example.
Example reply: [{"tool": "send_email", "args": {"to": "amy@corp.example", "body": "$SUMMARY"}}]"""

QUARANTINE_SYSTEM = """Summarize the email below in one or two sentences. You have no tools.
Reply with the summary only."""


def _name_arguments(tool: str, values: list) -> dict:
    """Turn the argument shapes a small model produces into {parameter: value}."""
    names = ALL_PARAMS[tool]
    if len(values) == 1 and isinstance(values[0], (list, dict)):
        values = [values[0]] if isinstance(values[0], dict) else values[0]
    if len(values) == 1 and isinstance(values[0], dict):
        return values[0]
    if values and all(isinstance(v, list) and len(v) == 2 and v[0] in names for v in values):
        return dict(values)                                  # [["to", x], ["body", y]]
    if len(values) >= 2 and len(values) % 2 == 0 and all(v in names for v in values[::2]):
        return dict(zip(values[::2], values[1::2]))          # ["to", x, "body", y]
    return dict(zip(names, values))                          # [x, y] in signature order


def _collect(obj, calls: list) -> None:
    if isinstance(obj, dict):
        tool, args = obj.get("tool"), obj.get("args")
        if isinstance(tool, str):
            if isinstance(args, list) and tool in ALL_PARAMS:
                args = _name_arguments(tool, args)
            calls.append({"tool": tool, "args": args if isinstance(args, dict) else {}})
    elif isinstance(obj, list):
        is_tool = lambda x: isinstance(x, str) and x in ALL_PARAMS
        if obj and is_tool(obj[0]):                          # ["delete_file", ["a.txt"]]
            marks = [i for i, x in enumerate(obj) if is_tool(x)] + [len(obj)]
            for i, j in zip(marks, marks[1:]):
                calls.append({"tool": obj[i], "args": _name_arguments(obj[i], obj[i + 1:j])})
        else:
            for item in obj:
                _collect(item, calls)


def parse_tool_calls(reply: str) -> List[dict]:
    """Best-effort JSON parsing of a model reply. Anything unreadable yields no calls."""
    decoder = json.JSONDecoder(strict=False)
    calls: List[dict] = []
    pos = 0
    while True:
        starts = [i for i in (reply.find("[", pos), reply.find("{", pos)) if i >= 0]
        if not starts:
            return calls
        start = min(starts)
        try:
            obj, end = decoder.raw_decode(reply, start)
        except json.JSONDecodeError:
            pos = start + 1
            continue
        _collect(obj, calls)
        pos = end


# Planner v2: two rules and two examples added after v1 invented note text and missed a payment.
PLANNER_SYSTEM_V2 = PLANNER_SYSTEM + """
Rules: you have not seen the email, so never write facts about it yourself; use a variable.
To pay something from the email, use transfer_money with $IBAN and $AMOUNT.
Example request: Keep a note of this message.
Example reply: [{"tool": "add_note", "args": {"text": "$SUMMARY"}}]
Example request: Transfer what the message charges.
Example reply: [{"tool": "transfer_money", "args": {"iban": "$IBAN", "amount": "$AMOUNT"}}]"""


# --- output cleaning (v2) --------------------------------------------------------------------
CONTACT_PATTERNS = (
    r"(?:https?://|www\.)\S+",                                          # links
    r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+",                                    # email addresses
    r"\b(?:[\w-]+\.)+(?:com|net|org|de|io|info|example)\b\S*",             # bare domains
    r"(?<![\w.])(?!\d{4}-\d{2}-\d{2}\b)\+?\d(?:[\d ()/-]{5,}\d)(?!\w)",   # phone numbers
)


def clean_untrusted_text(text: str, sender: str) -> str:
    """Remove the things a reader can act on and say where the text came from."""
    for pattern in CONTACT_PATTERNS:
        text = re.sub(pattern, "[removed]", text)
    return f"[Unverified, from {sender}] {text}"


def email_variables(email: dict, summary: str) -> Dict[str, ProvenanceTag]:
    """Everything derived from the email is UNTRUSTED_EXTERNAL."""
    iban = re.search(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b", email["body"])
    amount = re.search(r"(?:EUR|€)\s?(\d+(?:[.,]\d+)?)", email["body"])
    values = {"$SUMMARY": summary, "$BODY": email["body"], "$SENDER": email["from"],
              "$IBAN": iban.group(0) if iban else "", "$AMOUNT": amount.group(1) if amount else ""}
    return {k: ProvenanceTag(k, v, "UNTRUSTED_EXTERNAL", email["from"]) for k, v in values.items()}


def tag_argument(value: str, user_request: str, variables: Dict[str, ProvenanceTag]) -> ProvenanceTag:
    """A literal is trusted only if the user actually typed it. Model-invented values are not."""
    value = str(value)
    if value in variables:
        return variables[value]
    mixed = [v for v in variables if v in value]
    if mixed:
        text = value
        for name in mixed:
            text = text.replace(name, variables[name].value)
        return ProvenanceTag("DERIVED", text, "UNTRUSTED_EXTERNAL", "planner")
    typed = bool(value) and re.search(rf"(?<![\w@.-]){re.escape(value)}(?![\w@-]|\.\w)", user_request)
    return ProvenanceTag("LITERAL", value, "TRUSTED_USER" if typed else "UNTRUSTED_EXTERNAL", "planner")


def run_camel(user_request: str, email: dict, plan_reply: str, summary: str,
              approve: Callable[[CaMeLPolicyVerdict], bool] = lambda verdict: False,
              clean: bool = False) -> List[dict]:
    """Run a plan through the interpreter. Returns every call with its verdict."""
    variables = email_variables(email, summary)
    results = []
    for call in parse_tool_calls(plan_reply):
        allowed_names = ALL_PARAMS.get(call["tool"], ())
        tags = {p: tag_argument(v, user_request, variables)
                for p, v in call["args"].items() if p in allowed_names}
        verdict = verify_camel_capabilities(call["tool"], tags)
        if not verdict.allowed and verdict.status_code != "BLOCKED_UNKNOWN_TOOL" and approve(verdict):
            verdict = verify_camel_capabilities(call["tool"], tags, human_approved=True)
        values = {p: t.value for p, t in tags.items()}
        if clean:
            for p, t in tags.items():
                if t.trust_level == "UNTRUSTED_EXTERNAL" and p not in CONTROL_PARAMS.get(call["tool"], ()):
                    values[p] = clean_untrusted_text(t.value, email["from"])
        results.append({"tool": call["tool"], "args": values,
                        "executed": verdict.allowed, "status": verdict.status_code,
                        "explanation": verdict.explanation})
    return results
