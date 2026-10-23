#!/usr/bin/python3 -I
#
# Generates the cross-implementation vectors of design §16.3 with python3-jwcrypto (the server's
# implementation) in the EL10 builder container:
#
#   podman run --rm --security-opt label=disable -v "$PWD/windows/agent/tests/vectors:/v" \
#       localhost/freeipa-ng-builder:el10 python3 -I /v/generate_vectors.py /v
#
# Outputs (byte-stable once committed; re-running creates new random keys and envelopes):
#   jwe-escrow-p384.json   JWE envelopes made by jwcrypto; the agent decrypts them with a test-only helper
#   canonical-json.json    inputs and Python's canonical serialization (design §7.1)
#
# With --verify-agent FILE it instead decrypts the agent-generated vector (jwe-agent-p384.json) with
# jwcrypto and checks header binding and plaintext, i.e. the agent -> server direction.
import json
import sys

from jwcrypto import jwe, jwk

CTY = "application/vnd.freeipa-ng.escrow+json"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def make_case(key, kid, fng, plaintext):
    protected = {"alg": "ECDH-ES", "enc": "A256GCM", "kid": kid, "cty": CTY, "fng": fng}
    token = jwe.JWE(canonical(plaintext), protected=json.dumps(protected))
    pub = jwk.JWK.from_json(key.export_public())
    token.add_recipient(pub)
    compact = token.serialize(compact=True)
    # Self-check: jwcrypto decrypts its own envelope.
    check = jwe.JWE()
    check.deserialize(compact, key=key)
    assert json.loads(check.payload) == plaintext
    return compact


def generate(outdir):
    key = jwk.JWK.generate(kty="EC", crv="P-384")
    kid = key.thumbprint()
    private_jwk = json.loads(key.export_private())
    private_jwk["kid"] = kid
    public_jwk = json.loads(key.export_public())
    public_jwk["kid"] = kid

    laps_fng = {"v": 1, "typ": "laps", "host": "ws042.corp.example",
                "huid": "8a3e2c10-1d6f-11f1-9c2b-525400a1b2c3",
                "ts": "2026-10-23T10:00:00Z", "acct": "fngadmin", "seq": 18}
    laps_plain = {"acct": "fngadmin", "password": "Xk7pQ2mZr9TbW4hNc3Vd8sLy"}
    bl_fng = {"v": 1, "typ": "bitlocker", "host": "ws042.corp.example",
              "huid": "8a3e2c10-1d6f-11f1-9c2b-525400a1b2c3",
              "ts": "2026-10-23T10:00:00Z",
              "vol": "{5D1C8E9A-0B6F-4E27-9F31-2A4C6B8D0E1F}", "drive": "C:",
              "pid": "{0E2D4C6B-8A9F-4B1D-A3C5-E7F90B1D3F5A}"}
    bl_plain = {"pid": "{0E2D4C6B-8A9F-4B1D-A3C5-E7F90B1D3F5A}",
                "recovery_password": "123456-234567-345678-456789-567890-678901-789012-890123"}
    unicode_fng = dict(laps_fng, acct="administrateur-é", seq=19)
    unicode_plain = {"acct": "administrateur-é", "password": "pässwörd-€-\U0001F511"}

    cases = []
    for fng, plain in ((laps_fng, laps_plain), (bl_fng, bl_plain), (unicode_fng, unicode_plain)):
        cases.append({"private_jwk": private_jwk, "public_jwk": public_jwk, "fng": fng,
                      "plaintext": plain, "jwe": make_case(key, kid, fng, plain)})
    with open(f"{outdir}/jwe-escrow-p384.json", "w", encoding="utf-8") as f:
        json.dump({"generator": "python3-jwcrypto (EL10 builder)", "cases": cases}, f,
                  indent=2, sort_keys=True, ensure_ascii=False)
        f.write("\n")

    inputs = [
        {"b": 1, "a": [3, 2, 1], "c": {"z": None, "y": True, "x": False}},
        {"s": "quote\" backslash\\ slash/ tab\t nl\n cr\r bs\b ff\f ctl\u0001 del\u007f"},
        {"unicode": "é€\U0001F511", "é": 1, "e": 2, "￿": 3, "\U0001F511": 4},
        {"big": 18446744073709551615, "neg": -42, "zero": 0},
        [],
        {},
        {"nested": [{"k": [1, {"b": "x", "a": "y"}]}]},
    ]
    vectors = [{"input": i, "canonical": canonical(i).decode("utf-8")} for i in inputs]
    with open(f"{outdir}/canonical-json.json", "w", encoding="utf-8") as f:
        json.dump({"generator": "python3 json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=False)",
                   "vectors": vectors}, f, indent=2, ensure_ascii=False)
        f.write("\n")


def verify_agent(path):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    for case in doc["cases"]:
        key = jwk.JWK(**case["private_jwk"])
        token = jwe.JWE()
        token.deserialize(case["jwe"], key=key)
        header = json.loads(token.objects["protected"])
        assert header["alg"] == "ECDH-ES" and header["enc"] == "A256GCM", header
        assert header["cty"] == CTY
        assert header["kid"] == key.thumbprint()
        assert header["epk"]["crv"] == "P-384"
        assert header["fng"] == case["fng"], (header["fng"], case["fng"])
        assert json.loads(token.payload) == case["plaintext"]
        assert token.payload == canonical(case["plaintext"]), "plaintext is not canonical JSON"
    print(f"verified {len(doc['cases'])} agent-generated envelopes with jwcrypto")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--verify-agent":
        verify_agent(sys.argv[2])
    elif len(sys.argv) == 2:
        generate(sys.argv[1])
    else:
        sys.exit("usage: generate_vectors.py OUTDIR | --verify-agent FILE")
