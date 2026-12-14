# CozPy
CozPy is the Python implementation of [Coz](https://github.com/Cyphrme/Coz),
a modern cryptographic JSON messaging specification. The Go implementation is the
reference, and CozPy passes its shared conformance vectors unmodified
(`test/vectors.json`), including their error
codes.

## Install
CozPy is one file, `coz.py`, for Python 3.10+. Its only dependency is pyca
[cryptography](https://cryptography.io) 40 or later. pip is not needed:

```sh
sudo apt install python3-cryptography   # Or your distro's package.
PYTHONPATH=/path/to/CozPy python3 -c 'import coz'
```

Or with pip: `pip install cryptography`, then put `coz.py` on your path.

## Test
```sh
python3 -m unittest
```

## Example
```python
import coz

key = coz.new_key("ES256")
cz = key.sign_pay({"alg": "ES256", "msg": "Hello"})
print(cz.to_json())

cz = coz.Coz.from_json(cz.to_json())
pub = coz.Key(alg="ES256", pub=key.pub)
print(pub.verify_coz(cz))  # True
```

## API
Names follow Go's, in Python style. Bytes fields (`prv`, `pub`, `tmb`,
`cad`, `sig`, `czd`) are `bytes` and b64ut in JSON. JSON in and out is
`str`, and input may also be `bytes`. Every error is a `CozError`, and
its `.code` is one of the codes in `Code`, e.g. `"MISSING_PAY"`, the
same SCREAMING strings as Go's `errors.go` and `test/errors.json`.
Human messages are unchanged.

| Go                        | Python                                      |
| :------------------------ | :------------------------------------------ |
| `NewKey`                  | `new_key(alg)`                              |
| `Key.UnmarshalJSON`       | `Key.from_json(raw)`, `key.to_json()`       |
| `Key.Thumbprint`          | `key.thumbprint()`                          |
| `Key.Consistent`, `Valid` | `key.consistent()`, `key.valid()`           |
| `Key.Sign`, `Verify`      | `key.sign(dig)`, `key.verify(dig, sig)`     |
| `Key.SignPay`, `Raw`      | `key.sign_pay(d)`, `key.sign_pay_raw(d)`    |
| `Key.SignPayJSON`         | `key.sign_pay_json(raw)`                    |
| `Key.SignCoz`             | `key.sign_coz(cz)`                          |
| `Key.VerifyCoz`           | `key.verify_coz(cz)`                        |
| `Key.Revoke`, `IsRevoked` | `key.revoke()`, `key.is_revoked()`          |
| `Coz.UnmarshalJSON`       | `Coz.from_json(raw)`, `cz.to_json()`        |
| `Coz.Meta`, `MetaWithAlg` | `cz.meta()`, `cz.meta_with_alg(alg)`        |
| `Pay.UnmarshalJSON`       | `parse_pay(raw)`                            |
| `Canon`, `Canonical`      | `canon(raw)`, `canonical(raw, can)`         |
| `CanonicalHash`, `Hash`   | `canonical_hash(raw, can, h)`, `digest(h, b)` |
| `GenCzd`                  | `gen_czd(h, cad, sig)`                      |
| `Decode`, `B64.String`    | `b64_decode(s)`, `b64_encode(b)`            |
| `Marshal`                 | `marshal(v)`                                |

## Algorithms
ES224, ES256, ES384, ES512, ES256k, Ed25519 and Ed448, with hashes SHA-224,
SHA-256, SHA-384, SHA-512, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128
and SHAKE256.

## Divergences from Go
- Ed25519ph and Ed448ph are unsupported, since pyca/cryptography has no
  prehash EdDSA. `new_key` and `sign` raise, `verify` returns False, and
  `verify_coz` raises.
- Ed25519 verifies with OpenSSL's RFC 8032 check, not Go's ZIP-215. They differ
  only on crafted signatures with non-canonical or small-order points.
- Ed448 `pub` is not checked to be a valid point, since pyca can't decode
  one. An invalid `pub` still never verifies.
- CozPy does not refuse signing with a revoked key, so it never raises
  `REVOKED`.
- `canonical(raw, can)` with a `can` list raises `NOT_OBJECT` when raw is not
  an object. Go returns `TYPE`, and for `null` it succeeds.
- `sign_pay_json` raises `JSON` for an empty pay, where Go returns
  `MISSING_PAY`. `sign_pay(None)` raises `AttributeError`, and `sign` with an
  unknown alg raises `AttributeError`, both `CozError` in Go.
- Signing a `null` pay raises. Go signs it, but then rejects the coz.

## License
BSD 3-Clause. See [LICENSE.md](LICENSE.md).
