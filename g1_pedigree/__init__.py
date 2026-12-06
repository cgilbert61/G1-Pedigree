"""G1 Pedigree — Signer/Verifier SDK & CLI (G1163RT Security Labs)."""

from g1_pedigree.client import PedigreeClient, PedigreeError
from g1_pedigree.crypto import (
    LocalEd25519Signer,
    canonical_json,
    compute_sources_root,
    merkle_inclusion_proof,
    merkle_root,
    sha256_hex,
    uuidv7,
    vector_sha256_hex,
    verify_merkle_proof,
)
from g1_pedigree.verifier import PedigreeVerificationError, PedigreeVerifier
from g1_pedigree.work import PAYLOAD_TYPE_RULE_V2, PAYLOAD_TYPE_WORK_V2, WorkClient

__version__ = "0.2.0"

__all__ = [
    "LocalEd25519Signer",
    "PAYLOAD_TYPE_RULE_V2",
    "PAYLOAD_TYPE_WORK_V2",
    "PedigreeClient",
    "PedigreeError",
    "PedigreeVerificationError",
    "PedigreeVerifier",
    "WorkClient",
    "__version__",
    "canonical_json",
    "compute_sources_root",
    "merkle_inclusion_proof",
    "merkle_root",
    "sha256_hex",
    "uuidv7",
    "vector_sha256_hex",
    "verify_merkle_proof",
]
