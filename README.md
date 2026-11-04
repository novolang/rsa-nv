# rsa-nv

## What this is

RSA is a public-key system whose signature check is one modular
exponentiation followed by a comparison. This package does that check,
for the two signature schemes of [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017)
a TLS client meets on the public web: RSASSA-PKCS1-v1_5 and RSASSA-PSS,
each with SHA-256 or SHA-384. A key is built once from the modulus and
the exponent that an X.509 certificate carries, and a check answers true
or false.

It does not sign. A signer holds a secret and needs constant-time
exponentiation and blinding, and this package makes neither claim. It
does not parse DER either: the modulus and the exponent arrive as the
big-endian bytes of two integers, which is what
[asn1-nv](https://novo-lang.org/packages/asn1-nv) hands back.

## The two schemes

**PKCS#1 v1.5** (RFC 8017 section 8.2.2). The signature is raised to the
public exponent, and the result must equal one fixed byte string: `00 01`,
then `ff` bytes, then `00`, then the DER `DigestInfo` that names the hash,
then the digest. This package builds that string whole and compares it
with the recovered one. A signature whose padding is a variant of the
right one is refused, which closes the family of forgeries that parse the
padding leniently.

**PSS** (RFC 8017 section 8.1.2). The recovered value carries a salted
hash, masked with MGF1 over the same hash. The check unmasks it, reads
the salt, hashes the digest with the salt again and compares. The caller
names the salt length. TLS 1.3 uses the length of the hash.

| Quantity | Value |
| --- | --- |
| Smallest modulus accepted | 2048 bits |
| Largest modulus accepted | 8192 bits |
| Longest public exponent accepted | 32 bits |
| Hashes | SHA-256, SHA-384 |
| Signature length | exactly the modulus length in bytes |

## Install

```
novo pkg add rsa-nv
```

## Checking it

```
novo pkg build              # type- and effect-check the package
novo test tests --isolate   # one verdict per test
```

## Example

```novo
use std.bytes
use rsa

// `n` and `e` are the big-endian bytes of the key's modulus and
// exponent, `message` is what was signed and `sig` is the signature.
fn accepts(n: Bytes, e: Bytes, message: Bytes, sig: Bytes) -> Bool
    match rsa.public_key_from_bytes(n, e)
        Err(_)  => false
        Ok(key) => rsa.verify_pkcs1(key, rsa.RsaHash.Sha256, message, sig)
```

A PSS check adds the salt length:

```novo
use std.bytes
use rsa

fn accepts_pss(key: rsa.RsaPublicKey, message: Bytes, sig: Bytes) -> Bool
    rsa.verify_pss(key, rsa.RsaHash.Sha384, message, sig, 48)
```

The `_digest` forms, `verify_pkcs1_digest` and `verify_pss_digest`, take
the digest of the message instead of the message. A caller that hashed
the signed bytes already, such as a TLS transcript, uses those.

## What a check refuses

Every check answers `false`, and never an error, for: a signature whose
length is not the modulus length, a signature not below the modulus, a
padding that is not the expected one, a digest of the wrong width, and a
negative salt length or one the modulus is too short to hold. A public
key is refused earlier, by `public_key_from_bytes`, with an `RsaError`
that names the reason: a modulus under 2048 or over 8192 bits, an even
modulus, an exponent that is even, below 3 or longer than 32 bits.

## The layer, and why

`core`. Every function is arithmetic over bytes the caller holds. Nothing
is read, no clock is consulted and no randomness is drawn, because a
verification has no secret in it. The numbers are bigint-nv's limb lists
and the inputs are `Bytes`, so the package makes no claim for the
embedded tier.

## Timing

Nothing here is constant time, and nothing needs to be: the key, the
message and the signature are public. A caller that wants to hide *which*
signatures it checked has a different problem.

## What is measured

The signature checks run against all the valid and invalid cases of
Project Wycheproof's `rsa_signature` files for SHA-256 and SHA-384 at 2048,
3072 and 4096 bits (about 1,550 cases), and its `rsa_pss` files for
SHA-256 with a 0-byte and a 32-byte salt at 2048, 3072 and 4096 bits and
SHA-384 with a 48-byte salt at 2048 bits (about 560 cases). SHA-384 is
checked against FIPS 180-4 and Python's `hashlib`, and a 2049-bit key,
whose PSS encoded message is one byte shorter than the signature, is
signed here and verified by OpenSSL. The generators are in `tests/generate/`.

## SHA-384

crypto-nv carries SHA-256 and SHA-512 and no SHA-384. `src/sha384.nv`
runs crypto-nv's SHA-512 compression from SHA-384's own initial words and
keeps the first 48 bytes. It is public so that a package that needs
SHA-384 before crypto-nv has it can use it. When crypto-nv publishes
SHA-384, rsa-nv will call that and this module will go.

## Related packages

- [bigint-nv](https://novo-lang.org/packages/bigint-nv): the modular
  exponentiation.
- [p256-nv](https://novo-lang.org/packages/p256-nv): the elliptic-curve
  signatures of the same TLS certificates.
- [asn1-nv](https://novo-lang.org/packages/asn1-nv): reads the modulus and
  the exponent out of a certificate.
