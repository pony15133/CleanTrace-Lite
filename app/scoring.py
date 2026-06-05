"""Risk scoring for scan results, on a 1..10 scale."""

from __future__ import annotations

from app.scanner import ScanResult

# Per-category weights. Emails/phones are weighted heaviest because
# they're directly actionable for harassment / fraud / doxing.
WEIGHTS = {
    "email": 3,
    "phone": 3,
    "name": 1,
    "username": 2,
}


def compute_risk_score(result: ScanResult, *, protected: bool = False) -> int:
    """
    Convert a ScanResult into an integer risk score from 1..10.

    - Protected (whitelisted) URLs never exceed 1: they are monitor-only.
    - URLs we couldn't fetch return 1 (unknown / no evidence).
    - Otherwise: weighted sum of unique matches per category, capped to 10.
      A page with no hits returns 1 (lowest, but still "scanned").
    """
    if protected:
        return 1
    if result.fetch.error is not None:
        return 1

    unique_by_category: dict[str, set[str]] = {}
    for hit in result.matches:
        unique_by_category.setdefault(hit.category, set()).add(hit.value.lower())

    if not unique_by_category:
        return 1

    raw = 0
    for category, values in unique_by_category.items():
        raw += WEIGHTS.get(category, 1) * len(values)

    # Compress: 1 unique low-value hit -> ~2, lots of hits -> 10.
    score = min(10, max(2, raw + 1))
    return score


def severity_label(score: int) -> str:
    """Human-friendly label for a 1..10 score."""
    if score <= 2:
        return "low"
    if score <= 5:
        return "medium"
    if score <= 8:
        return "high"
    return "critical"
