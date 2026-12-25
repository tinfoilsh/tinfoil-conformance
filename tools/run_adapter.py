#!/usr/bin/env python3
"""Run v3 fixtures against any conformance adapter CLI.

Usage: run_adapter.py --adapter "cmd args..." [--dirs d1,d2 | fixture.json ...]

For every fixture: pipe input JSON to `cmd <stage>`, then assert the verdict
(exit code + accepted), the declared reject code, and any declared accept facts
(code_digest, measurements, channel keys, signing_key_hint, timestamp). For
client-scope-cache it asserts the request that the client sends. An adapter
that does not answer a fixture in time fails it. Exit nonzero on any mismatch.
"""

import argparse
import base64
import decimal
import glob
import json
import os
import subprocess
import sys

EXIT_ACCEPTED, EXIT_REJECTED, EXIT_UNSUPPORTED, EXIT_MALFORMED = 0, 10, 20, 30
# An adapter that has not answered a fixture after this long fails it, so
# that one that hangs fails the run instead of blocking it.
FIXTURE_TIMEOUT_S = 30
FACTS = ("code_digest", "code_measurement", "enclave_measurement",
         "tls_public_key_fp", "hpke_public_key", "signing_key_hint", "timestamp")
CACHE_SCOPE_STAGE = "client-scope-cache"
# The body members that a client-scope-cache fixture declares together.
CACHE_MEMBERS = ("user_cache_secret", "cache_salt")
# The types of a number of a sent body: an integer, and an exact decimal for a
# number with a fraction or an exponent.
JSON_NUMBERS = (int, decimal.Decimal)


def json_object(body):
    """The body as a JSON object whose numbers keep their precision, or None
    when it is not one or holds a number that no exact decimal can hold, such
    as one whose exponent is beyond the decimal limit."""
    try:
        value = json.loads(body, parse_float=decimal.Decimal)
    except (ValueError, decimal.InvalidOperation):
        return None
    return value if isinstance(value, dict) else None


def same_json(a, b):
    """Whether two parsed JSON values are equal as JSON: a boolean equals only
    a boolean, so that the number `1` is not `true`; a number equals a number
    of the same value; and any other value equals one of its own type."""
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, JSON_NUMBERS) and isinstance(b, JSON_NUMBERS):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same_json(a[name], b[name]) for name in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(map(same_json, a, b))
    return a == b


def json_text(value):
    """A value of a sent body as JSON text for a failure message. An exact
    decimal, which json cannot write, is shown as the nearest float."""
    return json.dumps(value, default=float)


def member_text(output, member):
    """A member of an output as JSON text for a failure message, or that the
    output has none: a member that is `null` is not an absent one."""
    return json.dumps(output[member]) if member in output else "no member"


def check_scoped_request(inp, exp, got):
    """What a client-scope-cache accept must send: the declared cache members
    in a body that is otherwise the input's, or the input body as it is when
    none is declared; and the declared header, or none."""
    body = base64.b64decode(inp["request_body_b64"])
    try:
        sent = base64.b64decode(got.get("request_body_b64"), validate=True)
    except (TypeError, ValueError):
        return ["request_body_b64: missing or not base64"]
    errs = []
    if all(member in exp for member in CACHE_MEMBERS):
        want, have = json_object(body), json_object(sent)
        if have is None:
            errs.append("request_body_b64: the sent body is not a JSON object, or holds a number out of range")
        else:
            for member in CACHE_MEMBERS:
                if have.get(member) != exp[member]:
                    errs.append(f"{member}: got {json_text(have.get(member))[:80]}, want {json.dumps(exp[member])}")
                want.pop(member, None)
                have.pop(member, None)
            if not same_json(have, want):
                errs.append("request_body_b64: the sent body changes another member of the input body")
    elif sent != body:
        errs.append("request_body_b64: the sent body is not the input body")
    if member_text(got, "cache_hints") != member_text(exp, "cache_hints"):
        errs.append(f"cache_hints: got {member_text(got, 'cache_hints')}, want {member_text(exp, 'cache_hints')}")
    return errs


def run_fixture(adapter, path):
    f = json.load(open(path))
    exp = f["expected"]
    try:
        proc = subprocess.run(adapter + [f["stage"]], input=json.dumps(f["input"]).encode(),
                              capture_output=True, timeout=FIXTURE_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return "FAIL", f"no answer after {FIXTURE_TIMEOUT_S}s", None, None
    if proc.returncode == EXIT_UNSUPPORTED:
        return "SKIP", "stage unsupported", proc.returncode, None
    try:
        out = json.loads(proc.stdout)
    except (ValueError, json.JSONDecodeError):
        return ("FAIL", f"no JSON output (exit {proc.returncode}); stderr: {proc.stderr[:300].decode(errors='replace')}",
                proc.returncode, None)

    errs = []
    if exp["accepted"]:
        if proc.returncode != EXIT_ACCEPTED or not out.get("accepted"):
            errs.append(f"rejected (exit {proc.returncode}, {out.get('rejection')})")
        else:
            got = out.get("outputs") or {}
            for k in FACTS:
                if k in exp and got.get(k) != exp[k]:
                    errs.append(f"{k}: got {json.dumps(got.get(k))[:80]}, want {json.dumps(exp[k])[:80]}")
            if f["stage"] == CACHE_SCOPE_STAGE:
                errs.extend(check_scoped_request(f["input"], exp, got))
    else:
        if proc.returncode not in (EXIT_REJECTED, EXIT_MALFORMED) or out.get("accepted"):
            errs.append(f"accepted (exit {proc.returncode}), want reject {exp.get('code')}")
        elif exp.get("code") and (out.get("rejection") or {}).get("code") != exp["code"]:
            errs.append(f"code: got {(out.get('rejection') or {}).get('code')}, want {exp['code']}")
    status = ("FAIL", "; ".join(errs)) if errs else ("PASS", "")
    return status[0], status[1], proc.returncode, out


def run_live(hostrepo, adapters):
    """Integration lane: each adapter verifies the live enclave through its
    public API; the emitted facts must be identical across adapters."""
    host, repo = hostrepo.split(",", 1)
    req = json.dumps({"host": host, "repo": repo}).encode()
    outputs = []
    for adapter in adapters:
        proc = subprocess.run(adapter + ["live-verify"], input=req, capture_output=True)
        name = " ".join(adapter)
        if proc.returncode == EXIT_UNSUPPORTED:
            print(f"SKIP  {name}: live-verify unsupported")
            continue
        try:
            out = json.loads(proc.stdout)
        except (ValueError, json.JSONDecodeError):
            print(f"FAIL  {name}: no JSON output (exit {proc.returncode}); "
                  f"stderr: {proc.stderr[:300].decode(errors='replace')}")
            return 1
        if proc.returncode != EXIT_ACCEPTED or not out.get("accepted"):
            print(f"FAIL  {name}: live verification rejected (exit {proc.returncode}, {out.get('rejection')})")
            return 1
        facts = out.get("outputs") or {}
        print(f"OK    {name}: digest={facts.get('code_digest', '')[:16]} binding={facts.get('channel_binding', 'n/a')}")
        outputs.append((name, facts))
    if len(outputs) < 2:
        print("live: fewer than two adapters produced facts; nothing to compare")
        return 0 if outputs else 1
    base_name, base = outputs[0]
    ok = True
    compared = ("code_digest", "code_measurement", "enclave_measurement",
                "tls_public_key_fp", "hpke_public_key")
    for name, facts in outputs[1:]:
        for k in compared:
            if facts.get(k) != base.get(k):
                print(f"DIVERGE {k}: {base_name}={json.dumps(base.get(k))[:60]} vs {name}={json.dumps(facts.get(k))[:60]}")
                ok = False
    print(f"\nlive facts {'IDENTICAL' if ok else 'DIVERGENT'} across {len(outputs)} adapters")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", action="append", required=True,
                    help="adapter command (repeatable; --live compares across all)")
    ap.add_argument("--dirs", help="comma-separated fixture dirs (default: all of vectors/v3)")
    ap.add_argument("--report", help="write a per-fixture JSON report (exit code + full wire output) here")
    ap.add_argument("--live", metavar="HOST,REPO",
                    help="integration lane: run each adapter's live-verify against a real "
                         "enclave and deep-compare the emitted facts across adapters")
    ap.add_argument("files", nargs="*", help="individual fixture files")
    args = ap.parse_args()
    if args.live:
        sys.exit(run_live(args.live, [a.split() for a in args.adapter]))
    if len(args.adapter) != 1:
        ap.error("multiple --adapter is only valid with --live")
    adapter = args.adapter[0].split()

    root = os.path.join(os.path.dirname(__file__), "..", "vectors", "v3")
    if args.files:
        groups = {"(files)": args.files}
    else:
        dirs = args.dirs.split(",") if args.dirs else sorted(os.listdir(root))
        groups = {d: sorted(glob.glob(os.path.join(root, d, "*.json"))) for d in dirs}

    total = failed = skipped = 0
    report = {}
    for name, files in groups.items():
        results = [(f, *run_fixture(adapter, f)) for f in files]
        npass = sum(1 for r in results if r[1] == "PASS")
        nskip = sum(1 for r in results if r[1] == "SKIP")
        nfail = len(results) - npass - nskip
        total += len(results); failed += nfail; skipped += nskip
        print(f"{name:18} {npass}/{len(results)} pass" + (f", {nskip} skip" if nskip else "") + (f", {nfail} FAIL" if nfail else ""))
        for f, s, msg, exit_code, out in results:
            if s == "FAIL":
                print(f"  FAIL {os.path.basename(f)}: {msg}")
            key = f"{name}/{os.path.basename(f)}"
            report[key] = {"status": s, "exit": exit_code, "output": out, **({"detail": msg} if msg else {})}
    print(f"\nTOTAL {total - failed - skipped}/{total} pass, {skipped} skip, {failed} fail")
    if args.report:
        json.dump({"adapter": args.adapter, "results": report}, open(args.report, "w"), indent=1, sort_keys=True)
        print(f"report: {args.report}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
