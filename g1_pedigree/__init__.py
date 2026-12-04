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

__version__ = "0.1.0"

__all__ = [
    "LocalEd25519Signer",
    "PedigreeClient",
    "PedigreeError",
    "PedigreeVerificationError",
    "PedigreeVerifier",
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
