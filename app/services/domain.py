from urllib.parse import urlparse


def extract_domain(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = (parsed.netloc or parsed.path).lower()
    if host.startswith("www."):
        host = host[4:]
    return host.split("/")[0].split(":")[0]


def domain_matches_whitelist(domain: str, whitelist: set[str]) -> bool:
    domain = domain.lower()
    for allowed in whitelist:
        allowed = allowed.lower().strip()
        if not allowed:
            continue
        if allowed.startswith("www."):
            allowed = allowed[4:]
        if domain == allowed or domain.endswith(f".{allowed}"):
            return True
    return False
