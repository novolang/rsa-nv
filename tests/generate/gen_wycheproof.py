# Generates a Wycheproof test file from Project Wycheproof JSON.
# Run with
#   python3 -I gen_wycheproof.py <kind> <out.nv> <json> [<json> ...]
# where <kind> is `pkcs1` or `pss`, then `novo fmt <out.nv>`.
#
# The inputs are C2SP/wycheproof testvectors_v1 files:
# rsa_signature_<bits>_<hash>_test.json for pkcs1 and
# rsa_pss_<bits>_<hash>_mgf1_<salt>_test.json for pss.
#
# One table pair per input: the keys (modulus, exponent) and the cases
# (key number, message, signature, verdict).  The cases the file marks
# `acceptable` are left out, because either answer is permitted for them.
import json, os, sys

kind, out = sys.argv[1], sys.argv[2]
suites = []
for path in sys.argv[3:]:
    d = json.load(open(path))
    name = os.path.basename(path)[:-len('_test.json')]
    keys, cases = [], []
    for g in d['testGroups']:
        if kind == 'pkcs1':
            pk = g['publicKey']
            n, e = pk['modulus'], pk['publicExponent']
            hashbits = int(g['sha'].split('-')[1])
            salt = 0
        else:
            assert g['mgf'] == 'MGF1' and g['mgfSha'] == g['sha']
            pk = g['publicKey']
            n, e = pk['modulus'], pk['publicExponent']
            hashbits = int(g['sha'].split('-')[1])
            salt = g['sLen']
        keys.append((n.lstrip('0') if len(n) % 2 == 0 else n, e))
        for t in g['tests']:
            if t['result'] == 'acceptable':
                continue
            cases.append((len(keys) - 1, t['msg'], t['sig'], '1' if t['result'] == 'valid' else '0', hashbits, salt))
    suites.append((name, keys, cases))

head = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'wycheproof_%s.nv.in' % kind)).read()
body = [head]
for i, (name, keys, cases) in enumerate(suites):
    body.append("fn keys_%d() -> [Str]\n    [" % i)
    for n, e in keys:
        body.append('        "%s", "%s",' % (n, e))
    body.append("    ]\n")
    body.append("fn cases_%d() -> [Str]\n    [" % i)
    for k, m, s, v, h, sl in cases:
        body.append('        "%d", "%s", "%s", "%s", "%d", "%d",' % (k, m, s, v, h, sl))
    body.append("    ]\n")
    body.append("@test\nfn test_%s() [io]\n    run_suite(\"%s\", keys_%d(), cases_%d())\n" % (name.replace('-', '_'), name, i, i))
open(out, 'w').write("\n".join(body))
print(name, [len(c) for _, _, c in suites])
