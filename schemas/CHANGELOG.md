# Schema Changelog

## v2.0.1 (2026-12-06)
- Additive V1 amendment (`derivation.v1.schema.json`): added `quantize` to `transform.class` enum, and optional `alternate_representations` and `store_quantization` fields on `derivative` for quantized-vector verification (`exact-vector`, `alternate-representation`, `chain-anchored`).

## v2.0.0 (2026-12-06)
- Added `work.v2.schema.json` (`application/vnd.g1.work.v2+json`) for the Governed-Work Profile.
- Added `rule.v2.schema.json` (`application/vnd.g1.rule.v2+json`) for Standing Rule Registry records.
- Extended `evidence.v1.schema.json` with additive V2 rule lifecycle and work verdict-change event types.
- V1 `derivation.v1.schema.json` remains unchanged.

## v1.0.0 (2026-12-04)
- Initial normative schema for `application/vnd.g1.derivation.v1+json` (`derivation.v1.schema.json`).
- First-class support for `batch_mode` (`single` | `batch`) with `items_root` and `item_count`.
- Formalized `provenance_basis` (`examined` | `declared`) and `expiry_basis` (`inherited` | `defaulted`).
- Initial WORM evidence log entry schema (`evidence.v1.schema.json`) with hash chaining and Ed25519 signatures.
