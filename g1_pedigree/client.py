"""HTTP Client for G1 Pedigree Core API."""

from __future__ import annotations

from typing import Any, Sequence

import httpx


class PedigreeError(RuntimeError):
    """Raised when the G1 Pedigree core returns an error response."""

    def __init__(self, status_code: int, message: str, body: dict[str, Any] | None = None):
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code
        self.body = body or {}


class PedigreeClient:
    """Thin, fail-closed HTTP client for g1-pedigree-core."""

    def __init__(self, base_url: str, api_key: str | None = None, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self._client = httpx.Client(base_url=self.base_url, timeout=timeout, trust_env=False)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "PedigreeClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _headers(self) -> dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.api_key:
            h["X-API-Key"] = self.api_key
        return h

    def _request(self, method: str, path: str, json_body: Any = None) -> Any:
        resp = self._client.request(method, path, headers=self._headers(), json=json_body)
        if resp.status_code >= 400:
            try:
                body = resp.json()
                msg = body.get("error", resp.text)
            except Exception:
                body = {}
                msg = resp.text
            raise PedigreeError(resp.status_code, msg, body)
        if resp.headers.get("content-type", "").startswith("application/json"):
            return resp.json()
        return resp.text

    def healthz(self) -> dict[str, Any]:
        return self._request("GET", "/healthz")

    def public_keys(self) -> list[dict[str, Any]]:
        return self._request("GET", "/v1/public-keys").get("keys", [])

    def register_public_key(self, key_record: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/public-keys", key_record)

    def rotate_keys(self) -> dict[str, Any]:
        return self._request("POST", "/v1/keys/rotate")

    def register_derivation(self, envelope: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/derivations", envelope)

    def attach_locator(self, record_id: str, system: str, store: str, key: str) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/v1/derivations/{record_id}/locator",
            {"system": system, "store": store, "key": key},
        )

    def sign(
        self,
        *,
        derivative: dict[str, Any],
        sources: Sequence[dict[str, Any]],
        transform: dict[str, Any],
        authority: dict[str, Any],
        asserted_classification: str | None = None,
        asserted_expires_at: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "derivative": derivative,
            "sources": list(sources),
            "transform": transform,
            "authority": authority,
        }
        if asserted_classification is not None:
            body["asserted_classification"] = asserted_classification
        if asserted_expires_at is not None:
            body["asserted_expires_at"] = asserted_expires_at
        return self._request("POST", "/v1/sign", body)

    def verify(
        self,
        *,
        record_id: str | None = None,
        locator: dict[str, str] | None = None,
        content_sha256: str | None = None,
        merkle_proof: Sequence[dict[str, str]] | None = None,
        allow_chain_anchored: bool = False,
        enforcement_mode: str = "enforce",
        call_site: str = "use",
        reject_external: bool = False,
        require_locator: bool = False,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "enforcement_mode": enforcement_mode,
            "call_site": call_site,
            "reject_external": reject_external,
            "require_locator": require_locator,
            "allow_chain_anchored": allow_chain_anchored,
        }
        if record_id:
            body["record_id"] = record_id
        if locator:
            body["locator"] = locator
        if content_sha256:
            body["content_sha256"] = content_sha256
        if merkle_proof:
            body["merkle_proof"] = list(merkle_proof)
        return self._request("POST", "/v1/verify", body)

    def list_records(self) -> list[dict[str, Any]]:
        return self._request("GET", "/v1/records").get("records", [])

    def ancestry(self, record_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/ancestry/{record_id}")

    def descendants(self, source_ref: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/descendants/{source_ref}")

    def revoke(self, source_ref: str, reason: str, authorizing_human: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/revoke",
            {
                "source_ref": source_ref,
                "reason": reason,
                "authorizing_human": authorizing_human,
            },
        )

    def deletion_proof(self, cascade_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/cascades/{cascade_id}/deletion-proof")

    def verify_evidence(self) -> dict[str, Any]:
        return self._request("GET", "/v1/evidence/verify")

    def export_evidence(self) -> str:
        return self._request("GET", "/v1/evidence/export")

    def absence_scan(self, store_type: str, locators: Sequence[dict[str, str]]) -> dict[str, Any]:
        return self._request("POST", "/v1/absence/scan", {"store_type": store_type, "locators": list(locators)})

    def absence_report(self) -> dict[str, Any]:
        return self._request("GET", "/v1/absence/report")

    def register_docket(
        self,
        *,
        docket_id: str,
        content_sha256: str,
        classification: str,
        handling_terms: Sequence[str],
        expires_at: str,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/trust/docket",
            {
                "docket_id": docket_id,
                "content_sha256": content_sha256,
                "classification": classification,
                "handling_terms": list(handling_terms),
                "expires_at": expires_at,
            },
        )

    def revoke_docket(self, docket_id: str, reason: str, authorizing_human: str, cascade: bool = True) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/v1/trust/docket/{docket_id}/revoke",
            {"reason": reason, "authorizing_human": authorizing_human, "cascade": cascade},
        )
