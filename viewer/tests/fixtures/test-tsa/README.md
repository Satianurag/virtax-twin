# TEST TSA fixture (public material only)

This folder holds a **test-only** RFC 3161 timestamp fixture used by `viewer/tests/` to prove the
VALID (anchored) verification path offline. It is **not** a trusted public timestamp authority.

- `test-tsa-root.pem` — self-signed test root CA (`CN=Virtax Twin TEST TSA Root (fixture)`).
- `test-tsa-signer.pem` — test TSA signer certificate (`CN=Virtax Twin TEST TSA Signer (fixture)`),
  critical `timeStamping` EKU, issued by the test root. The signer certificate is also embedded in the token.
- `checkpoint.tsr` — DER RFC 3161 TimeStampResp over the p0 checkpoint hash
  `c7cd6af113ffb8e90ad08267b0c73cf315eff5d72ef8d5cf1122e3a9f5499f90` (the SHA-256 messageImprint
  is the 32 raw checkpoint-hash bytes, matching `openssl ts -query -digest <hex>` and HOME-332 `anchor.rs`).
- `checkpoint.anchor.json` — anchor manifest (`v`, `kind`, `checkpoint_hash`, `tsa_url`, `gen_time`,
  `gen_time_unix`, `policy_oid`, `hash_alg`, `token_sha256`, `token_bytes`, `tsa_root_sha256`,
  `tsa_subject`, `query_sha256`).

No private key (`*.key`) from the fixture generation is committed anywhere in this repository.
The `clean` fixture case directory embeds these three files as `checkpoint.tsr`,
`checkpoint.anchor.json` and `tsa-root.pem` so `viewer/build.py` pins the test root from the case itself.
