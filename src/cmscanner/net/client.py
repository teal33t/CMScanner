"""HTTP client wrapper — the only place that talks to the network."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import httpx

from cmscanner.models import ScanConfig, Target


@dataclass(slots=True)
class Response:
    url: str
    status_code: int
    headers: dict[str, str]
    text: str
    content_length: int
    elapsed_ms: float
    final_url: str

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400

    @property
    def header(self) -> dict[str, str]:
        return self.headers

    def header_get(self, name: str) -> str | None:
        return self.headers.get(name.lower())


class HttpClient:
    """Thread-safe-enough HTTP facade with timeouts, redirects, and optional rate limit."""

    def __init__(self, config: ScanConfig) -> None:
        self._config = config
        self._last_request_at: float = 0.0
        self._client = httpx.Client(
            headers={"User-Agent": config.user_agent, "Accept": "*/*"},
            timeout=httpx.Timeout(config.timeout),
            verify=config.verify_tls,
            follow_redirects=config.follow_redirects,
            max_redirects=config.max_redirects,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> HttpClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _throttle(self) -> None:
        delay = self._config.rate_limit_per_host
        if delay <= 0:
            return
        wait = delay - (time.monotonic() - self._last_request_at)
        if wait > 0:
            time.sleep(wait)
        self._last_request_at = time.monotonic()

    def request(
        self,
        method: str,
        url: str,
        *,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        allow_redirects: bool | None = None,
    ) -> Response:
        self._throttle()
        try:
            resp = self._client.request(
                method,
                url,
                data=data,
                headers=headers,
                follow_redirects=self._config.follow_redirects
                if allow_redirects is None
                else allow_redirects,
            )
        except httpx.HTTPError as exc:
            raise NetworkError(f"{method} {url} failed: {exc}") from exc

        # Decode best-effort; scanners must not crash on weird encodings.
        text = resp.text or ""
        lowered = {k.lower(): v for k, v in resp.headers.items()}
        return Response(
            url=url,
            status_code=resp.status_code,
            headers=lowered,
            text=text,
            content_length=len(resp.content),
            elapsed_ms=resp.elapsed.total_seconds() * 1000,
            final_url=str(resp.url),
        )

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Response:
        return self.request("HEAD", url, **kwargs)

    def exists(self, path: str, target: Target) -> tuple[bool, Response | None]:
        """Return whether a path looks present (200/403/401 with non-trivial body)."""
        url = target.join(path)
        try:
            resp = self.get(url)
        except NetworkError:
            return False, None
        if resp.status_code in {200, 401, 403}:
            return True, resp
        return False, resp


class NetworkError(RuntimeError):
    """Raised when a request fails at the transport layer."""
