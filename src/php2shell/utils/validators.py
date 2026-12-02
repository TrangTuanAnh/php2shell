from urllib.parse import urlparse


def validate_url(target: str) -> str:
    if not target.startswith(("http://", "https://")):
        target = f"http://{target}"
    parsed = urlparse(target)
    if not parsed.hostname:
        raise ValueError(f"Invalid target URL: {target}")
    return target


def validate_port(port: int) -> int:
    if not 1 <= port <= 65535:
        raise ValueError(f"Port must be between 1 and 65535, got {port}")
    return port
