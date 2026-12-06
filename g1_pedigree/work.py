"""G1 Pedigree V2 — Governed-Work Profile SDK & Mint-at-Work Signer."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

from g1_pedigree.client import PedigreeClient
from g1_pedigree.crypto import sha256_hex

PAYLOAD_TYPE_WORK_V2 = "application/vnd.g1.work.v2+json"
PAYLOAD_TYPE_RULE_V2 = "application/vnd.g1.rule.v2+json"


class WorkClient:
    """
    Mint-at-work client for the G1 Pedigree V2 Governed-Work Profile.
    Intentionally provides no retrospective batch-minting mode (§5).
    """

    def __init__(self, client: PedigreeClient):
        self.client = client

    # --- Rule Registry (§4) ---

    def issue_rule(
        self,
        *,
        rule_id: str,
        statement: str,
        issuer_id: str,
        issuer_name: str,
        scope: Sequence[str],
        expiry: str | None = None,
        classification: str = "INTERNAL",
        handling_terms: Sequence[str] | None = None,
        issued_at: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "rule_id": rule_id,
            "statement": statement,
            "issued_by": {"principal_id": issuer_id, "display_name": issuer_name},
            "scope": list(scope),
            "classification": classification,
            "handling_terms": list(handling_terms or []),
        }
        if expiry:
            body["expiry"] = expiry
        if issued_at:
            body["issued_at"] = issued_at
        return self.client._request("POST", "/v2/rules", body)

    def supersede_rule(
        self,
        *,
        rule_id: str,
        statement: str,
        issuer_id: str,
        issuer_name: str,
        scope: Sequence[str] | None = None,
        reason: str = "",
        expiry: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "statement": statement,
            "issued_by": {"principal_id": issuer_id, "display_name": issuer_name},
            "reason": reason,
        }
        if scope:
            body["scope"] = list(scope)
        if expiry:
            body["expiry"] = expiry
        return self.client._request("POST", f"/v2/rules/{rule_id}/supersede", body)

    def revoke_rule(
        self,
        *,
        rule_id: str,
        version: int,
        reason: str,
        issuer_id: str,
        issuer_name: str,
    ) -> dict[str, Any]:
        return self.client._request(
            "POST",
            f"/v2/rules/{rule_id}/{version}/revoke",
            {
                "reason": reason,
                "issued_by": {"principal_id": issuer_id, "display_name": issuer_name},
            },
        )

    def resolve_rule(self, rule_id: str, version: int) -> dict[str, Any]:
        return self.client._request("GET", f"/v2/rules/{rule_id}/{version}")

    def in_force(self, scope: str = "", at: str | None = None) -> dict[str, Any]:
        params = []
        if scope:
            params.append(f"scope={scope}")
        if at:
            params.append(f"at={at}")
        qs = ("?" + "&".join(params)) if params else ""
        return self.client._request("GET", f"/v2/rules/in-force{qs}")

    # --- Mint-at-Work Signing & Verification (§3, §5, §7) ---

    def sign_work(
        self,
        *,
        artifact_path: str | Path | None = None,
        artifact_hash: str | None = None,
        media_type: str,
        locator: str,
        operation_class: str,
        operation_summary: str,
        worker_id: str,
        worker_kind: str,
        worker_name: str,
        effects: Sequence[dict[str, str]],
        scope: str | None = None,
        rules: Sequence[dict[str, Any]] | None = None,
        extra_sources: Sequence[dict[str, Any]] | None = None,
        issued_at: str | None = None,
    ) -> dict[str, Any]:
        if artifact_path is not None:
            fp = sha256_hex(Path(artifact_path).read_bytes())
        elif artifact_hash:
            fp = artifact_hash
        else:
            raise ValueError("either artifact_path or artifact_hash is required")

        body: dict[str, Any] = {
            "artifact": {
                "fingerprint": fp,
                "media_type": media_type,
                "locator": locator,
            },
            "operation": {
                "class": operation_class,
                "summary": operation_summary,
            },
            "worker": {
                "worker_id": worker_id,
                "worker_kind": worker_kind,
                "display_name": worker_name,
            },
            "effects": list(effects),
        }
        if scope:
            body["scope"] = scope
        if rules:
            body["rules"] = list(rules)
        if extra_sources:
            body["sources"] = list(extra_sources)
        if issued_at:
            body["issued_at"] = issued_at
        return self.client._request("POST", "/v2/work/sign", body)

    def register_work(self, envelope: dict[str, Any]) -> dict[str, Any]:
        return self.client._request("POST", "/v2/work", envelope)

    def verify_work(
        self,
        *,
        record_id: str | None = None,
        artifact_fingerprint: str | None = None,
        enforcement_mode: str = "enforce",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"enforcement_mode": enforcement_mode}
        if record_id:
            body["record_id"] = record_id
        if artifact_fingerprint:
            body["artifact_fingerprint"] = artifact_fingerprint
        return self.client._request("POST", "/v2/work/verify", body)

    # --- Reverse Index Queries (§6) & Papers View (§8) ---

    def artifacts_by_rule(self, rule_id: str, version: int | None = None) -> dict[str, Any]:
        qs = f"?version={version}" if version is not None else ""
        return self.client._request("GET", f"/v2/index/artifacts-by-rule/{rule_id}{qs}")

    def papers_for(self, fingerprint: str) -> dict[str, Any]:
        return self.client._request("GET", f"/v2/index/papers-for/{fingerprint}")

    def papers_view(self, fingerprint: str, fmt: str = "text") -> Any:
        return self.client._request("GET", f"/v2/papers/{fingerprint}?format={fmt}")
