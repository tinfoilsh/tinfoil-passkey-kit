"""Derives the removal-proof values in interop.json independently of the kit.

For each vector it computes the removal secret, HKDF-SHA-256 of the PRF
output salted with the wrapped key's IV under the info
"tinfoil-passkey-kit-removal-v1", and its verifier, the secret's SHA-256.
It also builds the vector that shares javascriptWrapped's PRF output under
another IV, and the negative PRF outputs: one of 31 bytes, and one that
opens no vector's wrapped key.

Needs the `cryptography` package:

    python3 Fixtures/removal_vectors.py          # prints the derived values
    python3 Fixtures/removal_vectors.py --check  # fails unless interop.json holds them
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FIXTURE = Path(__file__).with_name("interop.json")
REMOVAL_SECRET_INFO = b"tinfoil-passkey-kit-removal-v1"
DERIVED_BYTES = 32
BASE_VECTOR = "javascriptWrapped"
OTHER_IV_VECTOR = "sameOutputOtherIv"
OTHER_IV_HEX = "0c0b0a090807060504030201"
SHORT_PRF_OUTPUT_HEX = bytes(range(31)).hex()
NON_OPENING_PRF_OUTPUT_HEX = bytes(range(32, 64)).hex()


def hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=DERIVED_BYTES, salt=salt, info=info).derive(ikm)


def wrapping_key(prf_output: bytes, wrapped: dict) -> bytes:
    """The key-encryption key: HKDF-SHA-256 with an empty salt and the profile's info."""
    return hkdf(prf_output, b"", bytes.fromhex(wrapped["profile"]["hkdfInfoHex"]))


def opened(prf_output_hex: str, wrapped: dict) -> bytes | None:
    try:
        return AESGCM(wrapping_key(bytes.fromhex(prf_output_hex), wrapped)).decrypt(
            bytes.fromhex(wrapped["kekIvHex"]), bytes.fromhex(wrapped["wrappedKeyHex"]), None
        )
    except InvalidTag:
        return None


def removal_values(prf_output_hex: str, wrapped: dict) -> dict:
    secret = hkdf(bytes.fromhex(prf_output_hex), bytes.fromhex(wrapped["kekIvHex"]), REMOVAL_SECRET_INFO)
    return {"removalSecretHex": secret.hex(), "removalVerifierHex": hashlib.sha256(secret).hexdigest()}


def other_iv_vector(base: dict) -> dict:
    """base's key, PRF output and credential, wrapped under OTHER_IV_HEX."""
    wrapped = dict(base["wrappedKey"], kekIvHex=OTHER_IV_HEX)
    wrapped["wrappedKeyHex"] = AESGCM(wrapping_key(bytes.fromhex(base["prfOutputHex"]), wrapped)).encrypt(
        bytes.fromhex(OTHER_IV_HEX), bytes.fromhex(base["keyHex"]), None
    ).hex()
    record = json.loads(base["canonicalRecord"])
    if json.dumps(record, separators=(",", ":")) != base["canonicalRecord"]:
        raise SystemExit("the base vector's canonical record is not compact JSON in its own key order")
    record["kekIvHex"], record["wrappedKeyHex"] = wrapped["kekIvHex"], wrapped["wrappedKeyHex"]
    return {
        "wrappedKey": wrapped,
        "prfOutputHex": base["prfOutputHex"],
        "keyHex": base["keyHex"],
        **removal_values(base["prfOutputHex"], wrapped),
        "canonicalRecord": json.dumps(record, separators=(",", ":")),
    }


def derived(fixtures: dict) -> dict:
    vectors = {
        name: removal_values(vector["prfOutputHex"], vector["wrappedKey"])
        for name, vector in fixtures["vectors"].items()
        if name != OTHER_IV_VECTOR
    }
    vectors[OTHER_IV_VECTOR] = other_iv_vector(fixtures["vectors"][BASE_VECTOR])
    return {
        "vectors": vectors,
        "negative": {
            "shortPrfOutputHex": SHORT_PRF_OUTPUT_HEX,
            "nonOpeningPrfOutputHex": NON_OPENING_PRF_OUTPUT_HEX,
        },
    }


def problems(fixtures: dict) -> list[str]:
    expected = derived(fixtures)
    found = []
    for name, values in expected["vectors"].items():
        vector = fixtures["vectors"].get(name)
        if vector is None:
            found.append(f"{name}: missing")
            continue
        for field, value in values.items():
            if vector.get(field) != value:
                found.append(f"{name}.{field}: expected {value!r}")
    for name, vector in fixtures["vectors"].items():
        if opened(vector["prfOutputHex"], vector["wrappedKey"]) != bytes.fromhex(vector["keyHex"]):
            found.append(f"{name}: its PRF output does not open its wrapped key to keyHex")
        if opened(NON_OPENING_PRF_OUTPUT_HEX, vector["wrappedKey"]) is not None:
            found.append(f"{name}: nonOpeningPrfOutputHex opens it")
    if expected["vectors"][BASE_VECTOR]["removalSecretHex"] == expected["vectors"][OTHER_IV_VECTOR]["removalSecretHex"]:
        found.append(f"{OTHER_IV_VECTOR}: its removal secret equals {BASE_VECTOR}'s")
    for field, value in expected["negative"].items():
        if fixtures["negative"].get(field) != value:
            found.append(f"negative.{field}: expected {value!r}")
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail unless interop.json holds the derived values")
    fixtures = json.loads(FIXTURE.read_text())
    if not parser.parse_args().check:
        print(json.dumps(derived(fixtures), indent=2))
        return 0
    found = problems(fixtures)
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
