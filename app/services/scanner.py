import json
import re
from dataclasses import dataclass

from app.models import MonitorTarget


@dataclass
class Finding:
    kind: str
    value: str
    count: int


def _normalize_phone(value: str) -> str:
    return re.sub(r"\D", "", value)


def _count_occurrences(haystack: str, needle: str) -> int:
    if not needle:
        return 0
    lower_hay = haystack.lower()
    lower_needle = needle.lower()
    count = start = 0
    while True:
        idx = lower_hay.find(lower_needle, start)
        if idx == -1:
            break
        count += 1
        start = idx + len(lower_needle)
    return count


def scan_content(text: str, targets: list[MonitorTarget]) -> list[Finding]:
    findings: list[Finding] = []
    for target in targets:
        value = target.value.strip()
        if not value:
            continue
        if target.kind == "phone":
            digits = _normalize_phone(value)
            if digits:
                pattern = r"\D*".join(re.escape(d) for d in digits)
                matches = re.findall(pattern, text)
                count = len(matches) if matches else 0
            else:
                count = 0
        else:
            count = _count_occurrences(text, value)
        if count > 0:
            findings.append(Finding(kind=target.kind, value=value, count=count))
    return findings


def findings_to_json(findings: list[Finding]) -> str:
    return json.dumps([{"kind": f.kind, "value": f.value, "count": f.count} for f in findings])


def findings_from_json(raw: str | None) -> list[Finding]:
    if not raw:
        return []
    data = json.loads(raw)
    return [Finding(kind=item["kind"], value=item["value"], count=item["count"]) for item in data]
