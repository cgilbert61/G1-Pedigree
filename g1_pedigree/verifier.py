"""Fail-closed Pedigree Verifier wrapper for admission and point-of-use gates."""

from __future__ import annotations

from typing import Any, Sequence

from g1_pedigree.client import PedigreeClient


class PedigreeVerificationError(PermissionError):
    """Raised when fail-closed verification denies admission or use."""

    def __init__(self, verdict: dict[str, Any]):
        fl = verdict.get("failed_link") or {}
        code = fl.get("code", "VERIFICATION_FAILED")
        ref = fl.get("ref_id", verdict.get("record_id", "unknown"))
        detail = fl.get("detail", "derivation chain failed verification")
        super().__init__(f"[{code}] {ref}: {detail}")
        self.verdict = verdict


class PedigreeVerifier:
    """Embeddable fail-closed verifier supporting enforce and audit modes."""

    def __init__(self, client: PedigreeClient, mode: str = "enforce", reject_external: bool = False):
        if mode not in ("enforce", "audit"):
            raise ValueError("mode must be 'enforce' or 'audit'")
        self.client = client
        self.mode = mode
        self.reject_external = reject_external

    def verify_admission(
        self,
        *,
        record_id: str | None = None,
        locator: dict[str, str] | None = None,
        content_sha256: str | None = None,
        merkle_proof: Sequence[dict[str, str]] | None = None,
        require_locator: bool = True,
    ) -> dict[str, Any]:
        return self._verify(
            record_id=record_id,
            locator=locator,
            content_sha256=content_sha256,
            merkle_proof=merkle_proof,
            call_site="admission",
            require_locator=require_locator,
        )

    def verify_use(
        self,
        *,
        record_id: str | None = None,
        locator: dict[str, str] | None = None,
        content_sha256: str | None = None,
        merkle_proof: Sequence[dict[str, str]] | None = None,
        allow_chain_anchored: bool = False,
    ) -> dict[str, Any]:
        return self._verify(
            record_id=record_id,
            locator=locator,
            content_sha256=content_sha256,
            merkle_proof=merkle_proof,
            allow_chain_anchored=allow_chain_anchored,
            call_site="use",
            require_locator=False,
        )

    def _verify(
        self,
        *,
        record_id: str | None,
        locator: dict[str, str] | None,
        content_sha256: str | None,
        merkle_proof: Sequence[dict[str, str]] | None,
        call_site: str,
        require_locator: bool,
        allow_chain_anchored: bool = False,
    ) -> dict[str, Any]:
        try:
            verdict = self.client.verify(
                record_id=record_id,
                locator=locator,
                content_sha256=content_sha256,
                merkle_proof=merkle_proof,
                allow_chain_anchored=allow_chain_anchored,
                enforcement_mode=self.mode,
                call_site=call_site,
                reject_external=self.reject_external,
                require_locator=require_locator,
            )
        except Exception as exc:
            # Fail-closed when core is unreachable or errors
            verdict = {
                "valid": False,
                "allowed": self.mode == "audit",
                "enforcement_mode": self.mode,
                "call_site": call_site,
                "record_id": record_id or "",
                "failed_link": {
                    "ref_type": "core",
                    "ref_id": self.client.base_url,
                    "depth": 0,
                    "code": "CORE_UNREACHABLE",
                    "detail": str(exc),
                },
            }
        if not verdict.get("allowed", False):
            raise PedigreeVerificationError(verdict)
        return verdict
