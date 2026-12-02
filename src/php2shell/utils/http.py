import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


def create_session(
    timeout: int = 10,
    verify_ssl: bool = True,
    proxy: str | None = None,
    user_agent: str = "PHP2Shell/1.0",
) -> requests.Session:
    session = requests.Session()
    session.verify = verify_ssl
    session.headers["User-Agent"] = user_agent

    retry = Retry(total=2, backoff_factor=0.5, status_forcelist=[502, 503, 504])
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    if proxy:
        session.proxies = {"http": proxy, "https": proxy}

    session.timeout = timeout  # type: ignore[assignment]
    return session
