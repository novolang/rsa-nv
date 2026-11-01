# Changelog

Every published version, newest first. This file is on the publish
allow-list, so it travels with the package: it is the only thing a
consumer deciding whether to upgrade can read.

## 0.1.0

First release. `stability = "experimental"` and the toolchain floor is
`novo >= 0.22.0`.

### Added

- `RsaPublicKey`, `RsaHash` (`Sha256`, `Sha384`) and `RsaError`, and
  `public_key_from_bytes`, `modulus_bits`, `modulus_bytes`,
  `digest_bytes` and `digest_of`.
- `verify_pkcs1` and `verify_pkcs1_digest`: RSASSA-PKCS1-v1_5 after RFC
  8017 sections 8.2.2 and 9.2, by comparing the recovered message with
  the whole expected encoding.
- `verify_pss` and `verify_pss_digest`: RSASSA-PSS after RFC 8017
  sections 8.1.2 and 9.1.2, with MGF1 over the signature's hash and the
  salt length named by the caller.
- `sha384.sha384`, over crypto-nv's SHA-512 compression, because
  crypto-nv has no SHA-384.
- Tests against Project Wycheproof's RSA signature vectors, FIPS 180-4
  and OpenSSL, with the generators in `tests/generate/`.

### Known

- The dependency on bigint-nv is a development `path` entry: bigint-nv
  0.1.0 is not on the registry yet. It becomes `bigint-nv = "^0.1"`
  before this package publishes.
- No signing.
