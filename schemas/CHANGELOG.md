# Schema Changelog

## v1.0.0 (2026-12-04)
- Initial normative schema for `application/vnd.g1.derivation.v1+json` (`derivation.v1.schema.json`).
- First-class support for `batch_mode` (`single` | `batch`) with `items_root` and `item_count`.
- Formalized `provenance_basis` (`examined` | `declared`) and `expiry_basis` (`inherited` | `defaulted`).
- Initial WORM evidence log entry schema (`evidence.v1.schema.json`) with hash chaining and Ed25519 signatures.
