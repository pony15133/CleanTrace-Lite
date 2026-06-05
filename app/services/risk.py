from app.services.scanner import Finding

KIND_WEIGHT = {
    "email": 3,
    "phone": 2,
    "name": 2,
    "username": 1,
}


def compute_risk_score(findings: list[Finding], *, monitor_only: bool) -> int:
    if monitor_only:
        return 1

    if not findings:
        return 1

    raw = 0
    for finding in findings:
        weight = KIND_WEIGHT.get(finding.kind, 1)
        raw += weight * min(finding.count, 5)

    score = min(10, max(1, 1 + raw // 2))
    if len(findings) >= 3:
        score = min(10, score + 2)
    if any(f.kind == "email" and f.count >= 2 for f in findings):
        score = min(10, score + 1)
    return score
