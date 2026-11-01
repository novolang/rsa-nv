# Prints the fixtures tests/rsa_edge_tests.nv carries: a 2049-bit key, whose
# PSS encoded message is one byte shorter than the signature, with a valid
# RSASSA-PSS signature and a signature that fails on the dropped byte.
# The signature is made here from RFC 8017 § 9.1.1 and then checked by
# OpenSSL (the Python `cryptography` package) before it is written down.
# Run with `python3 -I gen_edge.py`, which fills `edge_tests.nv.in` and
# writes ../rsa_edge_tests.nv; then `novo fmt ../rsa_edge_tests.nv`.
import hashlib, random, os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

random.seed(20261101)

def is_prime(n):
    if n < 2: return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0: return n == p
    d, s = n - 1, 0
    while d % 2 == 0: d //= 2; s += 1
    for _ in range(24):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1: break
        else:
            return False
    return True

def prime(bits):
    while True:
        c = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(c) and (c - 1) % 65537 != 0:
            return c

while True:
    p, q = prime(1025), prime(1024)
    n = p * q
    if n.bit_length() == 2049: break
d = pow(65537, -1, (p - 1) * (q - 1))
k = 257
em_bits, em_len = 2048, 256

def mgf1(seed, ln):
    out = b''
    c = 0
    while len(out) < ln:
        out += hashlib.sha256(seed + c.to_bytes(4, 'big')).digest(); c += 1
    return out[:ln]

msg = b'rsa-nv 2049-bit key'
salt = bytes(range(32))
mh = hashlib.sha256(msg).digest()
h = hashlib.sha256(b'\0' * 8 + mh + salt).digest()
db = b'\0' * (em_len - 32 - 32 - 2) + b'\x01' + salt
mdb = bytes(a ^ b for a, b in zip(db, mgf1(h, len(db))))
em = mdb + h + b'\xbc'
assert em_len == len(em) and em[0] >> 0 < 256
sig = pow(int.from_bytes(em, 'big'), d, n).to_bytes(k, 'big')

pub = rsa.RSAPublicNumbers(65537, n).public_key()
pub.verify(sig, msg, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())

# a signature whose recovered value has a nonzero byte in front
while True:
    s = random.randrange(1, n)
    if pow(s, 65537, n) >> 2048:
        break
bad = s.to_bytes(k, 'big')
here = os.path.dirname(os.path.abspath(__file__))
t = open(os.path.join(here, 'edge_tests.nv.in')).read()
for key, val in (('MODULUS', n.to_bytes(k, 'big').hex()), ('MESSAGE', msg.hex()),
                 ('GOOD', sig.hex()), ('BAD', bad.hex())):
    t = t.replace('@' + key + '@', val)
open(os.path.join(here, '..', 'rsa_edge_tests.nv'), 'w').write(t)
