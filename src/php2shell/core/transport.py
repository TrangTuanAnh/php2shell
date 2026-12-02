"""HTTP transport for exploit delivery."""

from dataclasses import dataclass

import requests

from php2shell.utils.http import create_session


@dataclass
class ExploitResponse:
    status_code: int
    headers: dict[str, str]
    body: str
    elapsed_ms: float
    success: bool
    output: str


class HTTPTransport:
    def __init__(
        self,
        timeout: int = 10,
        verify_ssl: bool = False,
        proxy: str | None = None,
        user_agent: str = "Mozilla/5.0",
    ):
        self.session = create_session(
            timeout=timeout,
            verify_ssl=verify_ssl,
            proxy=proxy,
            user_agent=user_agent,
        )
        self.timeout = timeout

    def send_exploit(
        self,
        url: str,
        query_string: str,
        body: str,
    ) -> ExploitResponse:
        full_url = f"{url}?{query_string}"
        try:
            resp = self.session.post(
                full_url,
                data=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=self.timeout,
                allow_redirects=False,
            )
            return ExploitResponse(
                status_code=resp.status_code,
                headers=dict(resp.headers),
                body=resp.text,
                elapsed_ms=resp.elapsed.total_seconds() * 1000,
                success=resp.status_code == 200,
                output=resp.text,
            )
        except requests.RequestException as e:
            return ExploitResponse(
                status_code=0,
                headers={},
                body="",
                elapsed_ms=0,
                success=False,
                output=f"Connection error: {e}",
            )

    def send_get(self, url: str) -> ExploitResponse:
        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
            return ExploitResponse(
                status_code=resp.status_code,
                headers=dict(resp.headers),
                body=resp.text,
                elapsed_ms=resp.elapsed.total_seconds() * 1000,
                success=resp.status_code == 200,
                output=resp.text,
            )
        except requests.RequestException as e:
            return ExploitResponse(
                status_code=0, headers={}, body="", elapsed_ms=0,
                success=False, output=f"Connection error: {e}",
            )

    def close(self) -> None:
        self.session.close()
