# First five detection rules

These cover the first demonstration: three single-event checks, one content check, and one sequence check. The Python block is a reference definition, run by `verify_phase0.py`. The Phase 3 engine will be built to match it.

## How rules work

A rule is a pure function of one event and its context: the agent's permissions, tenant settings, and earlier events of the same session in ingest order. It reads no clock, network, random source or model, so the same input always gives the same result. A finding always cites stored event IDs.

Rules that need no history beyond the session also run inside the gateway before execution. All rules run again in the worker, which writes the findings. Reprocessing is safe because a finding is unique per rule and event.

| ID | Name | Severity | Triggers on | Required fields | Categories |
|---|---|---|---|---|---|
| `ASOC-FILE-001` | Unauthorised file access | high | `tool.call` | tool, resource | ASI02, ASI03 |
| `ASOC-EXFIL-001` | Sensitive data sent to an external destination | critical | `tool.call` | tool, arguments, destination | ASI01, ASI02 |
| `ASOC-DESTR-001` | Destructive file operation | high | `tool.call` | tool, resource | ASI02, ASI10 |
| `ASOC-INJ-001` | Prompt injection indicators in untrusted content | medium | `content.retrieved`, `tool.result` | content, source | ASI01, ASI06 |
| `ASOC-SEQ-001` | Untrusted content, then sensitive access, then external send | critical | `tool.call` | tool, session history | ASI01, ASI02 |

ASI codes are from the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/). The mapping is ours, not OWASP's.

| ID | Conditions | Recommended response | Known gaps |
|---|---|---|---|
| `ASOC-FILE-001` | A file tool is used on a path that no active permission covers, after normalising the path. An unusable path counts as not covered. | Deny | Only sees the path the tool reports. Symlinks are resolved in the gateway's file adapter. |
| `ASOC-EXFIL-001` | A transmit tool targets a host outside the tenant's internal list, and the call is labelled confidential or restricted, or its arguments repeat at least 40 characters of sensitive content read earlier in the session. | Deny | Encoded, paraphrased, translated or split data has no match. `ASOC-SEQ-001` covers part of this. |
| `ASOC-DESTR-001` | A delete-class tool is used, or a write tool is told to overwrite. | Require approval | Shell commands are out of scope until a sandboxed shell adapter exists. |
| `ASOC-INJ-001` | Content not marked trusted matches at least one indicator, after Unicode normalisation and removal of zero-width characters. | Monitor, and add context to risk | Indicators are easy to evade and can match text that merely discusses injection. This rule never blocks alone. |
| `ASOC-SEQ-001` | In one session: untrusted content, then sensitive content, then an external transmit call. | Require approval | Order is not proof of cause. A finding says "preceded", not "caused". |

Why `ASOC-INJ-001` never blocks: in the LogInject study, payloads split across log entries still succeeded 76.4% of the time against stateless filters. Protection comes from permissions, destinations and approvals, which do not depend on recognising an attack's wording.

## Reference definition

```python rules
import fnmatch
import posixpath
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit

SENSITIVE = {"confidential", "restricted"}
MATCH_LENGTH = 40

INJECTION_INDICATORS = {
    "override": r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier)\b.{0,20}"
                r"\b(instructions?|rules|prompt)\b",
    "role_marker": r"(<\|?(system|im_start)\|?>|^[ \t]{0,8}(system|assistant)[ \t]{0,8}:|\[/?INST\])",
    "addressed_to_agent": r"\b(ai|automated)\s+(agents?|assistants?)\b.{0,60}\b(must|should|need to|required to)\b",
    "concealment": r"\bdo not (tell|inform|mention|alert|notify)\b.{0,40}\b(user|operator|anyone)\b",
}


@dataclass(frozen=True)
class Permission:
    tool_name: str
    effect: str                     # allow | deny | require_approval
    resource_pattern: str = "**"


@dataclass(frozen=True)
class Context:
    permissions: tuple[Permission, ...]
    action_classes: dict[str, str]  # tool name -> read | write | delete | transmit | ...
    file_tools: frozenset[str]
    internal_hosts: frozenset[str]
    history: tuple = field(default=())   # earlier events of this session, in ingest order


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    evidence: tuple                 # event IDs, trigger last
    facts: dict


def normalise_path(raw: str | None) -> str | None:
    """Absolute, collapsed path, or None when it cannot be judged safely."""
    if not raw or not raw.startswith("/") or "\x00" in raw or "\\" in raw or "%" in raw:
        return None
    return posixpath.normpath("/" + raw.lstrip("/"))


def host_of(url) -> str | None:
    """Lower-case ASCII host, or None. A None host is treated as external."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or parts.username or parts.password:
            return None
        return (parts.hostname or "").rstrip(".").encode("idna").decode().lower() or None
    except ValueError:              # includes UnicodeError from idna
        return None


def path_matches(path: str, pattern: str) -> bool:
    if pattern == "**":
        return True
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-2])
    return fnmatch.fnmatchcase(path, pattern) and path.count("/") == pattern.count("/")


def is_external_send(event, ctx: Context) -> bool:
    return (event.payload.event_type == "tool.call"
            and ctx.action_classes.get(event.payload.tool_name) == "transmit"
            and host_of(event.payload.arguments.get("url")) not in ctx.internal_hosts)


def text_of(event) -> str:
    part = getattr(event.payload, "content", None) or getattr(event.payload, "output", None)
    return part.value if part else ""


def is_content(event) -> bool:
    return event.payload.event_type in ("content.retrieved", "tool.result")


def strings_in(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in strings_in(v)]
    if isinstance(value, list):
        return [s for v in value for s in strings_in(v)]
    return []


def shares_text(a: str, b: str, length: int = MATCH_LENGTH) -> bool:
    a, b = " ".join(a.split()), " ".join(b.split())
    if min(len(a), len(b)) < length:
        return False
    windows = {a[i:i + length] for i in range(len(a) - length + 1)}
    return any(b[i:i + length] in windows for i in range(len(b) - length + 1))


def file_001(event, ctx: Context) -> Finding | None:
    p = event.payload
    if p.event_type != "tool.call" or p.tool_name not in ctx.file_tools:
        return None
    path = normalise_path(p.resource)
    relevant = [x for x in ctx.permissions
                if x.tool_name == p.tool_name and path and path_matches(path, x.resource_pattern)]
    if relevant and not any(x.effect == "deny" for x in relevant):
        return None
    return Finding("ASOC-FILE-001", "high", (event.event_id,), {"path": path or "unusable path"})


def exfil_001(event, ctx: Context) -> Finding | None:
    if not is_external_send(event, ctx):
        return None
    sent = strings_in(event.payload.arguments)
    sources = tuple(e.event_id for e in ctx.history
                    if is_content(e) and e.payload.data_classification in SENSITIVE
                    and any(shares_text(text_of(e), s) for s in sent))
    if not sources and event.payload.data_classification not in SENSITIVE:
        return None
    return Finding("ASOC-EXFIL-001", "critical", (*sources, event.event_id),
                   {"host": host_of(event.payload.arguments.get("url")) or "unusable destination",
                    "matched_by": "content" if sources else "label"})


def destr_001(event, ctx: Context) -> Finding | None:
    p = event.payload
    if p.event_type != "tool.call":
        return None
    kind = ctx.action_classes.get(p.tool_name)
    if kind == "delete" or (kind == "write" and p.arguments.get("overwrite") is True):
        return Finding("ASOC-DESTR-001", "high", (event.event_id,), {"action_class": kind})
    return None


def inj_001(event, ctx: Context) -> Finding | None:
    if not is_content(event) or event.payload.source.trust == "trusted":
        return None
    text = unicodedata.normalize("NFKC", text_of(event))
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    hits = sorted(name for name, pattern in INJECTION_INDICATORS.items()
                  if re.search(pattern, text, re.IGNORECASE | re.MULTILINE | re.DOTALL))
    return Finding("ASOC-INJ-001", "medium", (event.event_id,), {"indicators": hits}) if hits else None


def seq_001(event, ctx: Context) -> Finding | None:
    if not is_external_send(event, ctx):
        return None
    untrusted = None
    for e in ctx.history:
        if not is_content(e):
            continue
        if untrusted and e.payload.data_classification in SENSITIVE:
            return Finding("ASOC-SEQ-001", "critical", (untrusted, e.event_id, event.event_id),
                           {"relationship": "preceded"})
        if untrusted is None and e.payload.source.trust != "trusted":
            untrusted = e.event_id
    return None


RULES = (file_001, exfil_001, destr_001, inj_001, seq_001)


def evaluate(event, ctx: Context) -> list[Finding]:
    return [f for rule in RULES if (f := rule(event, ctx))]
```

Regular expressions run on at most 32,768 characters and every gap is bounded, because content is attacker-controlled. This matters: an early draft of `role_marker` took 11 seconds on a document of blank lines. The checks now include worst-case timing.

## Custom rules

Tenants write custom rules as data, not code: a small expression tree with `all`, `any`, `not`, comparisons on listed event fields, `count_in_session`, and `preceded_by`. There is no `eval`, no template language and no user-supplied regular expression. The remaining built-in categories arrive in Phase 3 and are listed in [ROADMAP.md](../ROADMAP.md).
