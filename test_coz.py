"""Tests for coz: Coz's shared vectors plus a small table for the rest."""

import json
import os
import unittest

import coz

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test", "vectors.json")

# DIVERGENT names the vectors where Go accepts low-order or non-canonical
# EdDSA points that OpenSSL rejects. See the README.
DIVERGENT = {"ed25519 low-order", "ed25519 non-canonical R", "ed448 low-order"}


def supported(alg):
    """supported reports whether CozPy can verify alg."""
    return alg in coz.SIG_ALGS and alg not in coz.UNSUPPORTED


# Go signed {"alg":alg} for the algs the vectors don't cover: (alg, pub, sig).
GO = [
    ("ES224", "3dpDNg4ki2EVxgcLF2QpFKCELiZpJI9177lgpxiMxS0BRXsjwf7IcyjagihD-pts0gxq1hfFLag", "AGo8wUrbbwa_uQADwVCSaX3qIp5E-DuDUgbsAW5lMlOkeaF1Bw_1aQ6R9vcO7QcH16x36gIYLWk"),
    ("ES384", "M0nBb6YKPc7AJOZ8BfLoNfTtcSi1IoIMfJj5Zv2gCU8mV8r2dsB1VSztfMFMXaWU8feC8gOyrKEOfiZKYe8MBAE3wmCnUAvUMpjYstRB_KFBrtRwyaYTIfiJF9nu04t6", "8428KBDBhLwYB8yuCssarJ6g5-l6un3BezCyZnYC3Iy6Sci6e2C8sWO6fvTBazemTBizT5KhhbWIGkEZ_ID-ARDmCe5P_xrlSVLKD0c8cMeVlnplGjDu2MzA-V00dql-"),
    ("ES512", "ACfNK_akieC_cbqZxFIW1tL7VazA0UxzY53iLQyohpvUk7qOkC-t_MBuhbghmk5ubaOBEIp_kqkXROA6iHP8uHSnARfsRD8RdSfIZ4RtxAL7fbvmugzRuKBQAYs7dMyhc-9BzjYfHUsDpHVXUc011DMbNwD8jNpra0Od_q2rwXDEa86-", "AYNYnY_0vt0H4OmJm59znTe24Imlzmw4KfkevsEnAl855Z_AtY1NpsuGzVQ2GuU0DcP2oJrYMZh-ypGctwRsvzzOADB0-Ckbdl9jn0k_Gc0Yt7YLWZ19TBeVx1-roLujbIw-HGNwp-sVis2mnfCpb24ooX38evVEqQW8Q9xhOdkQebBZ"),
    ("ES256k", "y-UKRwZeWjOMNtJY4Xpoe9CCz6yKaDtoHYD6fLGfLwTSrpg3IKMqm-yWclfb8hMDNkFEqwf-3-j5hDsneLAyVg", "AydjyyCtyS4INYUPP4gG7zaYu8PwX-dr3esu6J8Ed9RsxCpRegQj74yYGsajKLj3Q2m_jdZCgAErdqrGhzQiTQ"),
    ("Ed448", "2P0ajgwl0I_3Zrf4fuF2bEDeMo78LBIPFFcQxyZeUfTyvk-jyrvJlV4ukr98ryoC_gSqrk7FDFEA", "Fo71fD5jRrZEfdxd9zQ4kStscXoIGBW6iaRfjGQWbqJPQVVCFWB9Sn5yFOnJLJwYqdUh3edlqeWA9QFqRL5tx8UtxDxDyJicEvvdrx4tP5hCOU5tnqMuwl7Rz-ll1ns_amUOFfZgWtL6tISehoxSticA"),
]


def run(case, keys):
    """run returns a vector case's outcome, error code, and absent fields, as
    Go's vecRun does."""
    raw = case.get("coz")
    if raw is None:
        raw = coz.b64_decode(case["coz_b64ut"])  # Bytes, e.g. invalid UTF-8.
    try:
        cz = coz.Coz.from_json(raw)
        if case["op"] == "meta":
            cz.meta()
            return "ok", "", [n for n in ("czd", "key", "sig") if not getattr(cz, n)]
        valid = coz.Key.from_json(json.dumps(keys[case["key"]])).verify_coz(cz)
    except coz.CozError as e:
        return "error", e.code, []
    return ("valid" if valid else "invalid"), "", []


class TestCoz(unittest.TestCase):
    """TestCoz tests the coz module."""

    def test_vectors(self):
        """test_vectors runs every case in Coz's test/vectors.json. It skips
        cases for an alg CozPy doesn't support and the divergences in the README,
        and names each skip."""
        with open(VECTORS, encoding="utf-8") as f:
            v = json.load(f)
        for c in v["cases"]:
            with self.subTest(op=c["op"], name=c["name"]):
                alg = v["keys"].get(c.get("key"), {}).get("alg")
                if alg and not supported(alg):
                    self.skipTest(f"{alg} is not supported by CozPy")
                if c["name"] in DIVERGENT:
                    self.skipTest("OpenSSL's EdDSA check differs from Go's")
                self.assertEqual(run(c, v["keys"]),
                                 (c["want"], c.get("code", ""), c.get("absent", [])))

    def test_algs(self):
        """test_algs verifies Go's signatures, and signs, verifies, and revokes
        with a new key, for every alg."""
        go = {a: (pub, sig) for a, pub, sig in GO}
        for alg in coz.SIG_ALGS:
            with self.subTest(alg=alg):
                if alg in coz.UNSUPPORTED:
                    self.assertRaises(coz.CozError, coz.new_key, alg)
                    continue
                if alg in go:
                    pub, sig = go[alg]
                    k = coz.Key(alg=alg, pub=coz.b64_decode(pub))
                    cz = coz.Coz(pay=f'{{"alg":"{alg}"}}', sig=coz.b64_decode(sig))
                    self.assertTrue(k.verify_coz(cz))
                k = coz.new_key(alg)
                pub = coz.Key.from_json(f'{{"alg":"{alg}","pub":"{coz.b64_encode(k.pub)}"}}')
                cz = k.sign_pay({"alg": alg, "now": 1, "tmb": coz.b64_encode(k.tmb)})
                self.assertGreater(json.loads(cz.pay)["now"], 1)
                self.assertTrue(pub.verify_coz(cz))
                self.assertTrue(pub.verify_coz(k.revoke()))
                self.assertTrue(k.is_revoked())

    def test_revoke_pub(self):
        """test_revoke_pub checks that revoke puts pub in pay only when pub is
        at most REVOKE_PUB_MAX, and that revoke_with_key attaches the public
        key without prv."""
        for name, alg, limit, want in [
            ("ES256", "ES256", coz.REVOKE_PUB_MAX, True),
            ("ES512", "ES512", coz.REVOKE_PUB_MAX, True),  # Exactly 132 bytes.
            ("over max", "ES256", 63, False),  # As for a pub over 132 bytes.
        ]:
            with self.subTest(name):
                k = coz.new_key(alg)
                coz.REVOKE_PUB_MAX, old = limit, coz.REVOKE_PUB_MAX
                try:
                    cz = k.revoke_with_key()
                finally:
                    coz.REVOKE_PUB_MAX = old
                self.assertEqual("pub" in json.loads(cz.pay), want)
                self.assertEqual(cz.key.to_json(), coz.Key(
                    alg=alg, tmb=k.tmb, pub=k.pub).to_json())
                got = coz.Coz.from_json(cz.to_json())
                self.assertTrue(got.key.verify_coz(got))
                self.assertTrue(coz.parse_pay(got.pay)[0].is_revoke())

    def test_errors(self):
        """test_errors checks errors the vectors don't cover."""
        golden = coz.Key(alg="ES256", pub=coz.b64_decode(
            "2nTOaFVm2QLxmUO_SjgyscVHBtvHEfo2rq65MvgNRjORojq39Haq9rXNxvXxwba_Xj0F5vZibJR3isBdOWbo5g"))
        self.assertEqual(coz.b64_encode(golden.thumbprint()),
                         "U5XUZots-WmQYcQWmsO751Xk0yeVi9XUKWQ2mGz6Aqg")
        big = '{"alg":"ES256","rvk":1,"msg":"' + "x" * coz.RVK_MAX_SIZE + '"}'
        k = coz.new_key("ES256")
        bad = coz.Key(alg="ES256", prv=b"\0" * 32)
        revoked = coz.new_key("ES256")
        revoked.revoke()
        revoked.revoke()  # Re-revoking is allowed.
        for name, code, f in [
            ("b64 padded", "TYPE", lambda: coz.b64_decode("AA==")),
            ("b64 trailing bits", "TYPE", lambda: coz.b64_decode("AB")),
            ("NaN", "JSON", lambda: coz.Coz.from_json('{"pay":{"a":NaN}}')),
            ("rvk size", "REVOKE_SIZE", lambda: coz.parse_pay(big)),
            ("unknown hash", "UNKNOWN_ALG", lambda: coz.digest("MD5", b"")),
            ("sign alg mismatch", "ALG_MISMATCH", lambda: k.sign_pay({"alg": "ES384"})),
            ("sign null pay", "TYPE", lambda: k.sign_pay_json("null")),
            ("sign bad prv", "KEY", lambda: bad.sign(b"x")),
            ("ph verify", "UNKNOWN_ALG", lambda: coz.Key(
                alg="Ed25519ph", pub=bytes(32)).verify_coz(coz.Coz(pay="{}", sig=bytes(64)))),
            ("revoke inconsistent", "KEY", lambda: coz.Key(alg="ES256").revoke()),
            ("sign revoked", "REVOKED", lambda: revoked.sign_pay({"alg": "ES256"})),
            ("sign coz revoked", "REVOKED", lambda: revoked.sign_coz(coz.Coz(pay="{}"))),
            ("canonical array", "TYPE", lambda: coz.canonical("[]", ["a"])),
            ("sign json empty", "MISSING_PAY", lambda: k.sign_pay_json("")),
            ("sign pay None", "MISSING_PAY", lambda: k.sign_pay(None)),
            ("sign unknown alg", "UNKNOWN_ALG", lambda: coz.Key(alg="nope").sign(b"x")),
            ("sign raw None", "MISSING_PAY", lambda: k.sign_pay_raw(None)),
            ("sign pay list", "NOT_OBJECT", lambda: k.sign_pay([])),
        ]:
            with self.subTest(name), self.assertRaises(coz.CozError) as cm:
                f()
            self.assertEqual(cm.exception.code, code)
        self.assertEqual(coz.canonical("null", ["a"]), "{}")  # As Go.


if __name__ == "__main__":
    unittest.main()
