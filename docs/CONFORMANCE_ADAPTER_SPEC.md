# Conformance Adapter Specification — v1.5.0

The normative contract a tinfoil SDK implements to be driven by the shared v3
conformance suite. An SDK that passes the suite under this contract rejects
under the same conditions, for the same reasons, and yields the same verified
facts as every other conforming SDK.

Keywords MUST / MUST NOT / SHOULD are RFC 2119. The JSON Schemas in
[`schemas/v3/`](../schemas/v3/) are authoritative for all wire shapes and
enums; this document defines the semantics. Reference implementation:
`tinfoil-go` `cmd/tinfoil-conformance` (built with `-tags tinfoil_conformance`).
Companion normative spec: [SDK_SURFACE_SPEC.md](SDK_SURFACE_SPEC.md) — the
public API surface an SDK exposes and the rule that the full-verify stage and
`live-verify` consume it. Informative companions:
[V3_CONFORMANCE_HARNESS_SPEC.md](V3_CONFORMANCE_HARNESS_SPEC.md)
(rule→stage map), [SPEC_COVERAGE_V3.md](SPEC_COVERAGE_V3.md) (coverage matrix).

Versioning: current contract version **1.5.0** (1.4.0 + the §2.4 stage,
`client-scope-cache`). Additive, backward-compatible
changes (new optional Input/expected fields, new stages) bump the minor;
anything an existing adapter would break on bumps the major. `Input.schema_version`
stays `"1"` for all 1.x.

## 1. Invocation

Each SDK ships an executable (any language) invoked as:

```
tinfoil-conformance <stage>        # Input JSON on stdin → Output JSON on stdout
tinfoil-conformance capabilities   # capabilities JSON on stdout, exit 0
```

**Exit codes are the verdict** (stdout is diagnostic/derived data):

| code | meaning |
|---|---|
| 0  | accepted; `outputs` populated |
| 10 | rejected; `rejection` populated |
| 20 | stage or capability not supported by this SDK |
| 30 | input did not parse (bad JSON / base64 / hex / pairing) |
| 1  | internal adapter error |

## 2. Stages

An adapter MUST implement `verify-attestation-v3`; the block stages are
RECOMMENDED (they localize failures but add no reach):

| stage | semantics |
|---|---|
| `verify-attestation-v3` | full flow: envelope check → code + platform provenance **with their freshness proofs** → quote authenticate → policy assemble + validate |
| `v3-check-envelope` | strict parse + nonce equality + endorsed-section hashes + report_data ladder only |
| `v3-authenticate-provenance` | sigstore-code bundle: identity, digest, predicate → code measurement |
| `v3-assemble-policy` | sigstore-platform bundle → endorsements artifact (fail-closed parse) |
| `v3-authenticate-quote` | CPU quote signature chain to the vendor root (no policy comparison) |
| `v3-authenticate-approval` | key-signed approval bundle (DSSE under a pinned key, witnessed by Rekor v2 inclusion proofs) → the verifying key's hint (§2.1) |
| `v3-verify-timestamp` | RFC 3161 timestamp response over given bytes, against the trusted root's timestamp authorities at the appraisal clock → genTime (§2.1) |
| `v3-authenticate-containers` | container build attestations: the builds the document's config requires, each against its image's entry (§2.2) |
| `v3-check-timestamped-envelope` | timestamped document: strict parse + `issued_at` challenge + endorsed-section hashes + report_data ladder under report-data/v2 only (§2.3) |
| `client-scope-cache` | request shaping of a router or gateway client: the cache members of the body and the `X-Tinfoil-Cache-Hints` header (§2.4) |

Unimplemented stages MUST exit 20 (never 1 or a wrong verdict).

### 2.1 Approval-bundle and timestamp stages (v1.2)

Two RECOMMENDED block stages drive the verifiers underneath provenance that
the document stages reach only indirectly. Both attribute every verification
failure to `PROVENANCE_REJECTED`. Exit codes, the Output envelope,
`schema_version` `"1"` and the `MALFORMED_INPUT` (exit 30) rules are
unchanged; an absent/empty `sigstore_trusted_root_json_b64` selects the
embedded production Sigstore root, as for every stage. The fixture schema
requires each stage's own Input members (§3) and does not require
`document_b64` for them.

**`v3-authenticate-approval`** verifies a key-signed approval bundle — the
form used for config endorsements and artifact-freshness approvals, signed
under a pinned key rather than a certificate. Input: `bundle_json_b64`,
`signing_keys_pem`, `artifact_digest_hex`, optional
`sigstore_trusted_root_json_b64` (its transparency logs verify the
checkpoints). The stage enforces, rejecting with `PROVENANCE_REJECTED`:

- **Bundle layout.** Media type `application/vnd.dev.sigstore.bundle.v0.3+json`;
  the verification material carries a public-key hint and no certificate (and
  not the legacy certificate-chain layout); a DSSE envelope with exactly one
  signature over an in-toto statement (payloadType
  `application/vnd.in-toto+json`); 1..8 tlog entries, every one kind
  `hashedrekord` version `0.0.2` with an inclusion proof, no inclusion
  promise and no `integratedTime`; no RFC 3161 timestamps in the bundle.
- **Key selection.** The hint names one of the pinned keys (hint = standard
  base64 of SHA-256 over the DER SubjectPublicKeyInfo). A non-empty DSSE
  `keyid` rejects — only an empty `keyid` verifies, even when the `keyid`
  equals the hint.
- **Log entries.** Each entry body is consistent with the envelope and the
  pinned key (`data.digest` = SHA-256 of the DSSE pre-authentication encoding;
  `signature.content` = the DSSE signature; verifier public key = the pinned
  SPKI); its inclusion proof verifies to the checkpoint root, and the
  checkpoint is signed by a transparency log in the trusted root (ECDSA P-256
  and Ed25519 logs).
- **Signature.** The DSSE signature verifies under the pinned key (ECDSA
  P-256 / SHA-256).
- **Subject.** Some subject of the statement carries `artifact_digest_hex` as
  its sha256 digest.

Malformed input (exit 30): undecodable base64/hex, empty `signing_keys_pem`,
a PEM block that is not a parseable public key, a key that repeats within
the set, a `sigstore_trusted_root_json_b64` that is not a trusted-root
document. Accept output: `signing_key_hint`, the hint of the key that
verified.

**`v3-verify-timestamp`** verifies an RFC 3161 timestamp response over given
bytes against the trusted root's timestamp authorities, at the appraisal
clock. Input: `timestamp_response_b64`, `timestamp_input_b64`,
`verification_time_unix` (REQUIRED for this stage), optional
`sigstore_trusted_root_json_b64` (its timestamp authorities). The stage
enforces, rejecting with `PROVENANCE_REJECTED`:

- **Status.** `granted` (0); any other status, including `grantedWithMods`
  (1), rejects.
- **Token.** A CMS SignedData with eContentType id-ct-TSTInfo; TSTInfo
  version 1; the messageImprint is SHA-256 over the input bytes with the
  SHA-256 algorithm identifier; the policy OID equals `1.3.6.1.4.1.57264.2`.
- **Authority.** The signer chains to a timestamp authority of the trusted
  root (leaf → root, the root byte-identical to the authority's); the leaf
  carries a critical extended-key-usage of timestamping only; the chain is
  valid at genTime; the authority's validity window contains genTime.
- **Appraisal window.** genTime lies in
  [`verification_time` − 7 days, `verification_time` + 5 minutes].
- **Size and encoding.** Input larger than 128 KiB or a response larger than
  64 KiB rejects; trailing bytes after the DER response reject.

Malformed input (exit 30): undecodable base64; `verification_time_unix`
absent or 0. Accept output: `timestamp`, the genTime as RFC 3339 in UTC at
second precision (e.g. `2026-11-03T21:32:16Z`).

### 2.2 Container provenance stage (v1.3)

A deployment config, which is JSON, may require the GitHub Actions build of
a container's image:

```json
{"containers": [{
  "name": "app",
  "image": "ghcr.io/example/app@sha256:<64 hex>",
  "provenance": {"github": {
    "repository": "example/app",
    "repository_id": "123456789",
    "workflow": "release.yml",
    "ref": "refs/tags/v1.4.2",
    "commit": "<40 hex>"}}}]}
```

A document proves the build of an image with a reference-values collateral
entry of format `https://tinfoil.sh/collateral/container-provenance/v1` whose
data is `{"digest": "<64 lowercase hex>", "sigstore_bundle": {…}}`: the
image's digest and a SLSA v1 build attestation of the image.

**`v3-authenticate-containers`** is a RECOMMENDED block stage that runs the
SDK's container check alone, on the config that a document carries. It
authenticates neither the config nor the quote. Input: `document_b64`, a v3
document decoded as the other block stages decode it, which carries the
config bytes in its `tinfoil-config` reference-values entry (format
`https://tinfoil.sh/collateral/config/v1`, data `{"config_base64": "…"}`), and
optional `sigstore_trusted_root_json_b64`. The stage adds no Input member and
no accept output, so an adapter built against 1.2 parses its fixtures and
exits 20. It enforces, rejecting with `PROVENANCE_REJECTED`:

- **Config.** The document carries a config entry, and the SDK's strict JSON
  parser reads its bytes.
- **Requirements.** A config without a `containers` member requires nothing;
  otherwise `containers` is an array of objects. A container without a
  `provenance` member requires nothing and is not read further. A
  `provenance` member is an object with exactly the member `github`, itself
  an object with exactly the members `repository`, `repository_id`,
  `workflow`, `ref` and `commit`, each a string; the container's `image` is
  then a string that ends with `@sha256:` and the 64 lowercase hex characters
  of the image digest. Anything else rejects, `null` in place of `containers`
  or of `provenance` included: a requirement that the verifier cannot read is
  never treated as met. The verifier checks nothing else about these values.
- **Entry.** A requirement is checked against the first container-provenance
  entry whose `digest` is the image digest, whatever the entry's id. A
  document without one rejects.
- **Bundle.** The entry's bundle verifies as a code-provenance bundle does,
  under a certificate whose OIDC issuer is GitHub Actions and whose runner
  environment is `github-hosted`, over an in-toto v1 statement with predicate
  type `https://slsa.dev/provenance/v1` whose **first** subject carries the
  image digest as its sha256 digest.
- **Certificate.** Five values of the certificate equal, as plain strings,
  what the requirement names: the source repository URI is
  `https://github.com/<repository>`, the source repository identifier is
  `<repository_id>`, the SAN is
  `https://github.com/<repository>/.github/workflows/<workflow>@<ref>`, the
  source repository ref is `<ref>` and the source repository digest is
  `<commit>`. No character of the requirement is a pattern: a `*` stands for
  itself. The SAN names the workflow file that signed and the source values
  name the run, so together they refuse a workflow called from another
  repository or from another ref.

Malformed input (exit 30) is as for the other block stages that take a
document. A container-provenance entry whose `digest` is not 64 lowercase hex
characters, that has no `sigstore_bundle` or that has another member does not
decode.

### 2.3 Timestamped envelope stage (v1.4)

A timestamped document (SPEC_V3 §2.2) binds the enclave's time in place of a
verifier's nonce. It differs from a nonce document in its `challenge` alone:

```json
"challenge": {
  "issued_at": "<8-byte lowercase hex>",
  "report_data": "<64-byte lowercase hex>",
  "report_data_algorithm": "https://tinfoil.sh/report-data/v2"
}
```

`issued_at` is the time in whole seconds since the Unix epoch, as 8 bytes,
big-endian: `000000006b1ca780` is 1797040000. `report_data` is the ladder of a
nonce document with the label `https://tinfoil.sh/report-data/v2` and, where
the nonce stands, `TIME32`: 24 zero bytes followed by the 8 bytes of
`issued_at`.

**`v3-check-timestamped-envelope`** is a RECOMMENDED block stage, the
counterpart of `v3-check-envelope` for a timestamped document. It
authenticates nothing and does not judge how old the time is: `issued_at`
means nothing until the CPU evidence authenticates `report_data`. Input:
`document_b64`. The stage adds no Input member and no accept output member,
so an adapter built against 1.3 parses its fixtures and exits 20. It
enforces, rejecting with `ENVELOPE_REJECTED`:

- **Parse.** The strict parsing and the document and section shapes that
  `v3-check-envelope` enforces.
- **Challenge.** The challenge carries `issued_at` under the algorithm
  `https://tinfoil.sh/report-data/v2`, and no `nonce`. A nonce document
  rejects, and so does a challenge with both members, with neither, with
  `issued_at` under `https://tinfoil.sh/report-data/v1`, or with any other
  algorithm. A member whose value is `null` or `""` is carried: it is never
  read as absent.
- **Time.** `issued_at` is a string of exactly 16 lowercase hex characters
  whose value is at most 253402300799 (`0000003afff4417f`, the last second
  of year 9999). Another encoding of the same time rejects, a JSON number
  included.
- **Bindings.** Each endorsed hash equals the SHA-256 of its decoded
  section, and `report_data` equals the ladder above.

Accept output: `timestamp`, the member that `v3-verify-timestamp` defines,
with `issued_at` as RFC 3339 in UTC at second precision (e.g.
`2026-12-12T01:46:40Z`).

`v3-check-envelope` rejects a timestamped document whatever `nonce_hex` is,
the `TIME32` of the document included, and a nonce document whose challenge
carries `issued_at`, `null` or `""` included. Malformed input (exit 30) is
as for the other block stages that take a document.

### 2.4 Cache scope stage (v1.5)

A router client and a gateway client scope the prompt cache of a request.
They write two values derived from a cache secret into its body, and a
gateway client adds a header of keyed tokens, the cache hints, by which a
gateway can keep requests that share a prompt prefix on one replica without
reading the prompt. The client specification is normative for these rules;
this section restates what the stage enforces.

**`client-scope-cache`** is a RECOMMENDED stage, and the only one that drives
the product client instead of the verifier: it runs the SDK's own request
shaping, the layer that runs before a body is sealed or sent over a pinned
connection, on one request. Like a block stage it MAY reach an internal
module. It contacts nothing and verifies nothing. Input: `route` (`router`
or `gateway`, the client that shapes the request), `user_cache_secret` (the
client's `UserCacheSecret` option), and `request_path` and
`request_body_b64`, the path and the body of a `POST` with
`Content-Type: application/json`. A credential on the request changes
nothing. The stage rejects nothing: every fixture is an accept.

- **Scoped requests.** A request is scoped when its path ends with
  `/chat/completions`, `/completions` or `/responses` and its body is exactly
  one JSON object. Any other request is sent with its body as it is, byte for
  byte, and with no header but the empty hint of a gateway client (Empty
  hint).
- **Secret.** `R` is the body's `user_cache_secret` when that is a non-empty
  string, and the client's secret otherwise, as UTF-8 bytes.
- **Body.** The client sets the body member `user_cache_secret` to the
  unpadded base64url of
  `HKDF-SHA256(IKM = R, salt = empty, info = "tinfoil/client-cache-secret/v1", L = 32)`
  and the member `cache_salt` to the same with the info
  `"tinfoil/client-cache-salt/v2"`, replacing a caller's value for either,
  whatever it is. Every other member keeps its value, and numbers keep their
  precision.
- **Hints.** On a scoped request a gateway client sets
  `X-Tinfoil-Cache-Hints` to
  `v=1; p=<token>; k=<token>; t=<token>; s=<token>; u=<token>; c=<token>; w=<0 or 1>; h=<0 or 1>; n=<decimal>`:
  the members in this order, separated by `; `. `token(name, input)` is the
  first 16 bytes of `HMAC-SHA256(K, name || 0x00 || input)` in lowercase hex,
  with
  `K = HKDF-SHA256(IKM = R, salt = empty, info = "tinfoil/client-cache-hints/v1", L = 32)`
  and `name` the member's letter. `p` has an empty input. `k` has the UTF-8
  bytes of the body's `prompt_cache_key`, and is left out unless that is a
  non-empty string. `t`, `s` and `u` have the flattening of the tools field,
  of the system field and of the user field, each within a budget of 1024
  bytes of its own; `c` has the flattening of the user field within a budget
  of 16384 bytes, followed by a frame of the decimal digits of the user
  field's `strings` (Sizes), so that its cost does not grow with the message
  and the whole length still tells two long messages apart. A token whose
  flattening is empty is left out. `w` is `1` when the flattenings of `t` and
  of `s` have 1020 bytes or more together, and `0` otherwise: the tools and
  the system prompt then fill one budget, which a flattening may end up to 4
  bytes short of. `h` is `1` when the request continues a conversation (Later
  turn), and `0` otherwise. `n` is the size of the prompt's text (Sizes).
  `w`, `h` and `n` are always present. A router client sets no such header.
- **Empty hint.** To a request that is not scoped and that names a model,
  which is when its body is exactly one JSON object with a string `model`
  member, a gateway client adds `X-Tinfoil-Cache-Hints` as
  `v=1; p=<token>; n=<decimal>`: `p` as above with the client's secret as
  `R`, also when the body carries a `user_cache_secret`, and `n` the number
  of bytes of the body. It has neither `w` nor `h`. A request that is not
  scoped and names no model has no header, and a router client sets none.
- **Fields.** The tools field is the body's `tools`. For a path that ends
  with `/chat/completions`, the system field is the `content` of the first
  object of `messages` whose `role` is `system` or `developer`, and the user
  field that of the first whose `role` is `user`. For `/responses`, the
  system field is `instructions`, or when that is absent or `null` the
  `content` of the first object of `input` whose `role` is `system` or
  `developer`; the user field is `input` when it is a string, and the
  `content` of its first object whose `role` is `user` when it is an array;
  a body with a `previous_response_id` that is present and not `null` has no
  user field, since its input holds the latest turn and not the first. For
  `/completions` the system field is `prompt`, and there is no user field: a
  bare prompt opens no conversation.
- **Flattening.** A value flattens into frames, each a 4-byte big-endian
  length followed by that many bytes: a string into a frame of its UTF-8
  bytes; `true` and `false` into a frame of that word; a number into a frame
  of its token as the body writes it; an array into the frames of its
  elements in order; an object into, for each member in ascending byte order
  of the names, a frame of the name and then the frames of the value; `null`
  and an absent field into nothing. Within a budget, a frame is written only
  while more than 4 bytes of the budget remain, and its content is cut to the
  bytes that remain after its length, which is the length of the content
  kept. The cut counts bytes and may fall inside a character.
- **Sizes.** `strings(v)` is the number of bytes of the strings in a value:
  for a string the length of its UTF-8 bytes; for an array the sum over its
  elements; for an object the sum over the values of its members, whose names
  do not count; and 0 for a number, a boolean, `null` and an absent value.
  `text(v)` is the text of a message's content or of a tool's output: for a
  string the length of its UTF-8 bytes; for an array the sum of `strings` of
  the `text` member of each element that is an object; and 0 for anything
  else. `n` is `strings(tools)` plus, for `/chat/completions`, the items of
  `messages`; for `/responses`, `strings(instructions)` and the items of
  `input`; and for `/completions`, `strings(prompt)`. The items of an array
  count, for each element that is an object, `text(content) +
  strings(tool_calls) + strings(arguments) + text(output)`; a `messages` or
  an `input` that is not an array counts its `strings`. So an inline image,
  audio or file adds nothing to `n`.
- **Later turn.** A request continues a conversation when an element of its
  history is an object whose `role` is `assistant` or whose `type` is
  `function_call` or `reasoning`, or when a `/responses` body has a
  `previous_response_id` that is present and not `null`. The history is
  `input` for `/responses` and `messages` for the other two endpoints, when
  that member is an array.

Accept output: `request_body_b64`, the body that the client sends, and
`cache_hints`, the value of the header, absent when the client sets none. A
fixture's `expected` declares `user_cache_secret` and `cache_salt` together,
the two members of the body that is sent, and it may declare `cache_hints`,
with them or alone. The suite asserts all three on every accept. With the two
members declared, the sent body is a JSON object that carries them with
these values and every other member of the input body with its value; with
neither declared, the sent body is the input body byte for byte.
`cache_hints` equals the declared value, and is absent when the fixture
declares none.

Malformed input (exit 30): a `route` other than the two, an empty
`user_cache_secret`, or undecodable base64.

## 3. Input semantics

Shape: [`input.schema.json`](../schemas/v3/input.schema.json). Beyond the shape:

- **Trust-root injection.** `amd_root_ca_pem`+`ask_pem` (both or neither),
  `intel_sgx_root_pem`, `sigstore_trusted_root_json_b64` replace the SDK's
  embedded production anchors for this run only. An **absent/empty field
  selects the embedded production root** — that is how embedded-root and
  real-frozen fixtures exercise the true production path. Root injection MUST
  NOT be reachable through the SDK's public production API (gate it: build
  tag, adapter-only parameter, or equivalent).
- **`verification_time_unix`** pins the verification clock — collateral
  validity windows (CRL `thisUpdate`/`nextUpdate`, certificate validity at the
  quote layer) **and** the freshness appraisal time. `0`/absent = current
  time. Sigstore bundle verification itself is unaffected (it uses the
  bundle's own observer timestamps).
- `nonce_hex` is the *verifier's* nonce. The adapter MUST use it — never the
  document's echoed nonce — as the expected value.
- `schema_version` MUST equal `"1"`; anything else is malformed (exit 30).
- `document_b64` is the Input of the document stages (§2 table, first five
  rows, and the §2.2 and §2.3 stages); the fixture schema requires it there
  and not for the §2.1 and §2.4 stages.
- **`v3-authenticate-approval`** reads `bundle_json_b64` (base64 of the
  Sigstore bundle JSON), `signing_keys_pem` (array of ≥1 PEM `PUBLIC KEY`
  blocks, PKIX ECDSA P-256, the keys the adapter pins) and
  `artifact_digest_hex` (64 lowercase hex, the SHA-256 the statement's
  subject must carry).
- **`v3-verify-timestamp`** reads `timestamp_response_b64` (base64 DER
  TimeStampResp), `timestamp_input_b64` (base64 of the bytes the message
  imprint covers) and `verification_time_unix`, which for this stage is the
  appraisal clock and REQUIRED (absent/0 is malformed, exit 30).
- **`v3-authenticate-containers`** reads `document_b64` and
  `sigstore_trusted_root_json_b64`. It compares no nonce, takes no pin and
  reads no clock.
- **`v3-check-timestamped-envelope`** reads `document_b64` alone. It compares
  no nonce, takes no pin and reads no clock.
- **`client-scope-cache`** reads `route`, `user_cache_secret`, `request_path`
  and `request_body_b64` (base64 of the request body as the caller wrote it).
  It takes no document, no root and no clock.
- When a document carries more than one reference-values entry of the same
  format (distinct ids — duplicate ids already reject at parse), the **first**
  entry in collateral order is used.

## 4. Output semantics

Shape: [`output.schema.json`](../schemas/v3/output.schema.json). Exactly one of
`outputs` / `rejection`.

**On accept**, `outputs` MUST carry the verified facts: `code_digest`,
`code_measurement` and `enclave_measurement` (each `{type, registers}`, laid
out as below), and the endorsed channel keys
`tls_public_key_fp` / `hpke_public_key`. On `verify-attestation-v3` both keys
are REQUIRED: a document that verifies but endorses no usable `tls` (spki-fp)
and `hpke` (x25519) crypto-material entry MUST reject with `ENVELOPE_REJECTED` —
every real client would fail such a document at channel binding. When a
fixture's `expected` declares any of these, the suite asserts byte-exact
equality — an adapter that accepts but yields a different digest, a
mis-ordered/mis-typed register set, or the wrong channel key is
**non-conformant**.

The §2.1 stages yield their own facts: `v3-authenticate-approval` MUST carry
`signing_key_hint` (the hint of the pinned key that verified) and
`v3-verify-timestamp` MUST carry `timestamp` (genTime, RFC 3339 UTC, second
precision). A fixture's `expected` may declare either; the suite asserts it on
accept exactly as it asserts the facts above. `v3-authenticate-containers`
yields none. `v3-check-timestamped-envelope` MUST carry `timestamp` (the
document's `issued_at`, in the same form). `client-scope-cache` MUST carry
`request_body_b64`, and `cache_hints` when the client sets the header; the
suite asserts them as §2.4 says.

Measurements are laid out per platform, each register lowercase hex:

| `type` | `registers` |
|---|---|
| `https://tinfoil.sh/predicate/sev-snp-guest/v2` | `[launch]` |
| `https://tinfoil.sh/predicate/tdx-guest/v2` | `[MRTD, RTMR0, RTMR1, RTMR2, RTMR3]` |

`enclave_measurement` is the quote's registers, all set. On
`verify-attestation-v3`, `code_measurement` is the registers the release fixes,
in the layout of the enclave's platform, with `""` for a register the release
leaves to the platform endorsement or the verifier: a
`snp-tdx-multiplatform/v1` release on TDX fixes only RTMR1 and RTMR2.
`v3-authenticate-provenance` sees no quote, so its `code_measurement` is the
signed predicate as is: `snp-tdx-multiplatform/v1` with
`[SNP launch, RTMR1, RTMR2]`.

**On reject**, `rejection.code` MUST be one of the closed taxonomy, attributed
to the *verification step that failed* (never derived by matching error
strings):

| code | layer |
|---|---|
| `ENVELOPE_REJECTED` | document parse/shape, nonce equality, endorsed-section hashes, report_data ladder |
| `PROVENANCE_REJECTED` | a Sigstore artifact (code, platform, or **freshness witness**) failed authentication: chain, SCT, tlog, observer timestamp, identity, subject digest, predicate parse, tag/commit extraction, freshness window; every verification failure of the §2.1 and §2.2 stages |
| `QUOTE_REJECTED` | the hardware quote is not authentic: signature/chain/collateral/vendor structure |
| `POLICY_REJECTED` | the quote is authentic but fails the endorsed policy/identity/shape comparison |
| `MALFORMED_INPUT` | the adapter input itself did not parse, or its pin names nothing while the verifier uses default config trust (exit 30) |

The QUOTE/POLICY boundary is normative: not-authentic vs
authentic-but-noncompliant. Fixture `expected.code` values are assigned from
the spec matrix, never recorded from an implementation.

## 5. Freshness

Since v3 requires per-artifact freshness (#109), a conforming adapter MUST
verify, inside `verify-attestation-v3`: the `code-freshness` and
`platform-freshness` reference-values entries exist, each is a DSSE bundle
signed under the freshness-witness identity, endorses exactly the
authenticated artifact (repo/tag/commit/subject/digest), and its earliest
transparency-log timestamp is within **MaxFreshnessAge = 7 days** (future skew
≤ 5 minutes) of the appraisal time (§3). All freshness failures are
`PROVENANCE_REJECTED`.

## 6. Capabilities

Shape: [`capabilities.schema.json`](../schemas/v3/capabilities.schema.json).
Declares `stages_supported` (listing the §2.1 to §2.4 stage names when
implemented — they add no capability flags), `synthetic_roots` (which vendor roots the
adapter can inject), `freshness_enforced` (true for any SDK on the current v3
verifier). The suite uses capabilities to gate fixtures; behavioral divergence
is expressed as a capability, never as a tolerated failing fixture.

## 7. Integration lane (v1.1)

The fixture stages prove the *verifier*; the integration lane proves the SDK
**as applications consume it** — the public production entry point, embedded
roots, current time, no injection seams.

- **`live-verify`** (SHOULD): `tinfoil-conformance live-verify` reads
  `{"host": "...", "repo": "..."}` on stdin, fetches a fresh attestation with a
  fresh random nonce, verifies it through the SDK's **public API** (never the
  adapter's composed flow or injected seams), and emits the standard Output
  (all accept facts) plus, when the platform can inspect the transport,
  `outputs.channel_binding: "tls-spki"` after asserting that the SPKI SHA-256
  fingerprint of the live connection's leaf certificate (`CertPubkeyFP`,
  [SDK_SURFACE_SPEC.md](SDK_SURFACE_SPEC.md) §2.7) equals the endorsed
  `tls_public_key_fp`.
  `outputs.channel_binding` names the check the *adapter* performed; the
  adapter is test tooling and MAY dial TLS even when the shipped product
  cannot (e.g. a browser SDK whose Node adapter checks tls-spki). Exit codes
  as §1.
- The runner's `--live host,repo` mode drives every adapter's `live-verify`
  and **deep-compares the emitted facts across SDKs** — the live analogue of
  the fixture-level output-equivalence oracle.
- Capabilities declare `"live_verify": true|false` and
  `"channel_binding": "tls-spki"|"hpke"|"none"`.
- **capture** (SHOULD): a subcommand that fetches a live enclave's v3
  attestation, verifies it against the embedded production roots, and — only
  if accepted — freezes it as a fixture pinned to its capture time
  (`verification_time_unix`).

## 8. Running the suite

```
python3 tools/validate_suite.py                                  # fixtures + matrix gate
python3 tools/run_adapter.py --adapter "<cmd>" [--dirs a,b,...]  # drive any adapter
```

`run_adapter.py` asserts, per fixture: the verdict (exit code + `accepted`),
the declared `expected.code`, and every declared accept fact, and for
`client-scope-cache` the request that the client sends (§2.4). An adapter that
has not answered a fixture after 30 seconds fails it. An adapter is
conforming at a given suite revision when it passes all fixtures its
capabilities cover.
