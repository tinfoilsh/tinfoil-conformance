#!/usr/bin/env python3
"""Generate the timestamped-envelope fixtures (vectors/v3/timestamped-envelope/)
for the `v3-check-timestamped-envelope` stage (CONFORMANCE_ADAPTER_SPEC §2.3).

A timestamped document (SPEC_V3 §2.2) binds the enclave's time in place of a
verifier's nonce: its challenge carries `issued_at`, 8 bytes of lowercase hex,
under report-data/v2, and no nonce. Like the envelope stage, this one needs no
crypto: it parses strictly, requires the timestamped challenge and recomputes
the section hashes and report_data. Every rejection is one change away from
the base document, which is accepted, and attributes to ENVELOPE_REJECTED.
Accepts report `issued_at` as `timestamp`. Emits the shared fixture format
{id, stage, input, expected}; each vector function's docstring says what it
exercises.

Run from the repo root:  python3 fixturegen/v3/gen_timestamped_envelope.py
"""

import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "fixturegen" / "v3"))

from gen_envelope import (  # noqa: E402
    ISSUED_AT, REPO, REPORT_DATA_V1, b64, base_doc, canon, ladder, time32, timestamped_doc)

STAGE = "v3-check-timestamped-envelope"
OUT_DIR = REPO_ROOT / "vectors" / "v3" / "timestamped-envelope"

# The latest time a document may carry: 9999-12-31T23:59:59Z.
MAX_ISSUED_AT = 253402300799
# Times past it that a careless reader could still take for valid ones: the
# largest integer that every number type holds exactly, and all 8 bytes set,
# which is -1 when the bytes are taken as signed.
MAX_SAFE_INTEGER = 2**53 - 1
ALL_BITS_SET = 2**64 - 1

TIME32 = time32(ISSUED_AT)
UNKNOWN_ALGORITHM = "https://tinfoil.sh/report-data/v3"
OTHER_TLS_FP = hashlib.sha256(b"substituted-tls-spki").hexdigest()
REJECT = {"accepted": False, "code": "ENVELOPE_REJECTED"}


def issued_at_hex(issued_at: int) -> str:
    return issued_at.to_bytes(8, "big").hex()


def accept(issued_at: int) -> dict:
    """The accept of a document issued at issued_at."""
    return {"accepted": True,
            "timestamp": datetime.fromtimestamp(issued_at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def out_of_range_at(issued_at: int) -> tuple:
    """The rejection of a document whose report_data is correct for a time out of range."""
    return canon(timestamped_doc(issued_at)), REJECT


def with_challenge(**members) -> bytes:
    """The base document with challenge members set."""
    d = timestamped_doc()
    d["challenge"].update(members)
    return canon(d)


def nonce_doc_for_the_time() -> dict:
    """A valid nonce document whose nonce is the TIME32 of the base time."""
    d = base_doc()
    d["challenge"]["nonce"] = TIME32.hex()
    d["challenge"]["report_data"] = ladder(REPORT_DATA_V1, TIME32, d)
    return d


# Documents that are accepted.
def happy():
    """The base document."""
    return canon(timestamped_doc()), accept(ISSUED_AT)


def pos_epoch():
    """The earliest time, all zeros."""
    return canon(timestamped_doc(0)), accept(0)


def pos_max():
    """The latest time allowed, the last second of year 9999: a time of more than 32 bits."""
    return canon(timestamped_doc(MAX_ISSUED_AT)), accept(MAX_ISSUED_AT)


# The kind of the document.
def nonce_document():
    """A nonce document, which v3-check-envelope accepts."""
    return canon(base_doc()), REJECT


def relabeled_nonce_document():
    """A nonce document for TIME32 rewritten as a timestamped one: its report_data is still the report-data/v1 ladder."""
    return with_challenge(report_data=nonce_doc_for_the_time()["challenge"]["report_data"]), REJECT


def nonce_document_with_issued_at():
    """A nonce document for TIME32, valid as one, with issued_at added to its challenge."""
    d = nonce_doc_for_the_time()
    d["challenge"]["issued_at"] = issued_at_hex(ISSUED_AT)
    return canon(d), REJECT


# The members of the challenge.
def no_issued_at():
    """The challenge carries neither issued_at nor a nonce."""
    d = timestamped_doc()
    del d["challenge"]["issued_at"]
    return canon(d), REJECT


def with_nonce():
    """The challenge carries a nonce, the TIME32 of its time, beside issued_at."""
    return with_challenge(nonce=TIME32.hex()), REJECT


def nonce_null():
    """The challenge carries a null nonce beside issued_at: the member is carried, not absent."""
    return with_challenge(nonce=None), REJECT


def nonce_empty():
    """The challenge carries an empty nonce beside issued_at."""
    return with_challenge(nonce=""), REJECT


def v1_algorithm():
    """issued_at under report-data/v1."""
    return with_challenge(report_data_algorithm=REPORT_DATA_V1), REJECT


def v1_algorithm_with_nonce():
    """issued_at and a nonce under report-data/v1."""
    return with_challenge(nonce=TIME32.hex(), report_data_algorithm=REPORT_DATA_V1), REJECT


def unknown_algorithm():
    """An algorithm that is neither report-data/v1 nor report-data/v2."""
    return with_challenge(report_data_algorithm=UNKNOWN_ALGORITHM), REJECT


def challenge_unknown_member():
    """The challenge carries a member that the format does not define."""
    return with_challenge(extra_field=1), REJECT


def issued_at_duplicate():
    """issued_at twice with the same value; a dict cannot hold both, so the bytes are patched."""
    member = b'"issued_at":"%s"' % issued_at_hex(ISSUED_AT).encode()
    raw = canon(timestamped_doc())
    assert raw.count(member) == 1
    return raw.replace(member, member + b"," + member), REJECT


# The encoding and the range of issued_at. Each of the first four still
# stands for the base time, so only a strict parser refuses it; each of the
# last four is bound by the report_data that is correct for it, so only the
# range refuses it.
def issued_at_number():
    """issued_at as a JSON number of seconds."""
    return with_challenge(issued_at=ISSUED_AT), REJECT


def issued_at_uppercase():
    """issued_at in uppercase hex."""
    return with_challenge(issued_at=issued_at_hex(ISSUED_AT).upper()), REJECT


def issued_at_short():
    """issued_at as 7 bytes: the leading zero byte is left out."""
    return with_challenge(issued_at=issued_at_hex(ISSUED_AT)[2:]), REJECT


def issued_at_long():
    """issued_at as 9 bytes: one more leading zero byte."""
    return with_challenge(issued_at="00" + issued_at_hex(ISSUED_AT)), REJECT


def out_of_range():
    """One second past the latest time, the first of year 10000."""
    return out_of_range_at(MAX_ISSUED_AT + 1)


def out_of_range_53_bits():
    """2^53 - 1."""
    return out_of_range_at(MAX_SAFE_INTEGER)


def out_of_range_54_bits():
    """2^53."""
    return out_of_range_at(MAX_SAFE_INTEGER + 1)


def out_of_range_64_bits():
    """All 8 bytes set."""
    return out_of_range_at(ALL_BITS_SET)


# The bindings.
def other_time():
    """issued_at one second later than the time that report_data binds."""
    return with_challenge(issued_at=issued_at_hex(ISSUED_AT + 1)), REJECT


def section_tampered():
    """The crypto_material section endorses another TLS key than the one that was hashed."""
    d = timestamped_doc()
    section = json.loads(base64.b64decode(d["crypto_material"]))
    section["items"][0]["data"] = OTHER_TLS_FP
    d["crypto_material"] = b64(canon(section))
    return canon(d), REJECT


VECTORS = {
    "timestamped-happy": happy,
    "timestamped-pos-epoch": pos_epoch,
    "timestamped-pos-max": pos_max,
    "timestamped-nonce-document": nonce_document,
    "timestamped-relabeled-nonce-document": relabeled_nonce_document,
    "timestamped-nonce-document-with-issued-at": nonce_document_with_issued_at,
    "timestamped-no-issued-at": no_issued_at,
    "timestamped-with-nonce": with_nonce,
    "timestamped-nonce-null": nonce_null,
    "timestamped-nonce-empty": nonce_empty,
    "timestamped-v1-algorithm": v1_algorithm,
    "timestamped-v1-algorithm-with-nonce": v1_algorithm_with_nonce,
    "timestamped-unknown-algorithm": unknown_algorithm,
    "timestamped-challenge-unknown-member": challenge_unknown_member,
    "timestamped-issued-at-duplicate": issued_at_duplicate,
    "timestamped-issued-at-number": issued_at_number,
    "timestamped-issued-at-uppercase": issued_at_uppercase,
    "timestamped-issued-at-short": issued_at_short,
    "timestamped-issued-at-long": issued_at_long,
    "timestamped-out-of-range": out_of_range,
    "timestamped-out-of-range-53-bits": out_of_range_53_bits,
    "timestamped-out-of-range-54-bits": out_of_range_54_bits,
    "timestamped-out-of-range-64-bits": out_of_range_64_bits,
    "timestamped-other-time": other_time,
    "timestamped-section-tampered": section_tampered,
}


def fixture(fid, doc, expected):
    return {
        "id": fid,
        "stage": STAGE,
        "input": {"schema_version": "1", "document_b64": b64(doc), "repo": REPO},
        "expected": expected,
    }


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    for fid, vector in VECTORS.items():
        with open(OUT_DIR / (fid + ".json"), "w") as fh:
            fh.write(json.dumps(fixture(fid, *vector()), indent=2) + "\n")
    print(f"wrote {len(VECTORS)} timestamped-envelope fixtures to {OUT_DIR.relative_to(REPO_ROOT)}/")


if __name__ == "__main__":
    main()
