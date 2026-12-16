#!/usr/bin/env python3
"""Generate the cache-scope fixtures (vectors/v3/cache-scope/) for the
`client-scope-cache` stage (CONFORMANCE_ADAPTER_SPEC §2.4).

A client scopes the prompt cache of a POST to chat completions, completions or
responses. It derives two values from the request's cache secret and writes
them into the body as `user_cache_secret` and `cache_salt`, and a gateway
client adds the `X-Tinfoil-Cache-Hints` header: keyed tokens of the body's
tools, system prompt and first user message, and the body's size. The
derivations are those of the client specification. The flattening is the one
that the inference router applies to its prefix window
(`cacheroute.flattenValue` in tinfoilsh/confidential-model-router), here with
a budget of its own for each field.

Every fixture is accepted: the stage rejects nothing. Before it writes
anything, the generator reproduces answers that were computed independently
of it (KNOWN_ANSWERS). Emits the shared fixture format {id, stage, input,
expected}; each vector function's docstring says what it exercises.

Run from the repo root:  uv run --with cryptography fixturegen/v3/gen_cache_scope.py
"""

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

STAGE = "client-scope-cache"
OUT_DIR = REPO_ROOT / "vectors" / "v3" / "cache-scope"

ROUTER = "router"
GATEWAY = "gateway"

# The body members that the client writes.
SECRET_FIELD = "user_cache_secret"
SALT_FIELD = "cache_salt"

# HKDF-SHA256 labels of the three values derived from a request's cache secret.
SECRET_INFO = b"tinfoil/client-cache-secret/v1"
SALT_INFO = b"tinfoil/client-cache-salt/v2"
HINTS_KEY_INFO = b"tinfoil/client-cache-hints/v1"
DERIVED_BYTES = 32

HINTS_VERSION = "1"
# A token is this many leading bytes of its HMAC-SHA256.
TOKEN_BYTES = 16
# Bytes of flattening that the tools, system and first-user tokens each cover.
FIELD_BUDGET = 1024
# A frame is a 4-byte big-endian length before its content.
FRAME_HEADER_BYTES = 4

CHAT_PATH = "/v1/chat/completions"
COMPLETIONS_PATH = "/v1/completions"
RESPONSES_PATH = "/v1/responses"
EMBEDDINGS_PATH = "/v1/embeddings"
# The endpoints whose requests a client scopes, matched as suffixes of the path.
CHAT_SUFFIX = "/chat/completions"
COMPLETIONS_SUFFIX = "/completions"
RESPONSES_SUFFIX = "/responses"
SYSTEM_ROLES = ("system", "developer")
USER_ROLES = ("user",)

CLIENT_SECRET = "test-secret"
CALLER_SECRET = "caller-secret"
MODEL = "test-model"

ALL_TOKENS_BODY = (
    b'{"model":"test-model","prompt_cache_key":"spec",'
    b'"tools":[{"strict":true,"name":"f","n":1.5}],'
    b'"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}')
LONG_MESSAGE = "word " * 400

# Answers computed independently of this generator, by fixture id.
KNOWN_ANSWERS = {
    "gateway-all-tokens": {
        SECRET_FIELD: "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4",
        SALT_FIELD: "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes",
        "cache_hints": "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; k=51bdb59471bd66de059ebb31078d37a3; "
                       "t=6d8e0eab54c5877e6fddf427d0ad6bc0; s=f182391294f72c108830a4841b5eecc1; "
                       "u=547ca5cd239b55d21b629ae556826be4; c=36a2a06026fdd9f98935dbc585c5c944; n=174",
    },
    "gateway-first-message-past-budget": {
        SECRET_FIELD: "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4",
        SALT_FIELD: "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes",
        "cache_hints": "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; u=5e9ba26abd879cd7f132ab411c54cb89; "
                       "c=b2ba624e9fd5a2fa25182d000a0c3017; n=2064",
    },
}


class NumberToken(str):
    """A JSON number as the body writes it."""


def parse(body: bytes):
    """The body as a JSON value whose numbers keep their tokens, or None when it is not JSON."""
    try:
        return json.loads(body, parse_float=NumberToken, parse_int=NumberToken)
    except ValueError:
        return None


def is_string(value) -> bool:
    return type(value) is str


def derive(root: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=DERIVED_BYTES, salt=None, info=info).derive(root.encode())


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def append_frame(buf: bytearray, content: bytes, budget):
    """Append the length of content and content, cut to what the budget leaves."""
    if budget is not None:
        room = budget - len(buf) - FRAME_HEADER_BYTES
        if room <= 0:
            return
        content = content[:room]
    buf += len(content).to_bytes(FRAME_HEADER_BYTES, "big") + content


def append_flattened(buf: bytearray, value, budget):
    if budget is not None and len(buf) >= budget:
        return
    if isinstance(value, bool):
        append_frame(buf, b"true" if value else b"false", budget)
    elif isinstance(value, str):
        append_frame(buf, value.encode(), budget)
    elif isinstance(value, list):
        for element in value:
            append_flattened(buf, element, budget)
    elif isinstance(value, dict):
        for name in sorted(value, key=str.encode):
            if budget is not None and len(buf) >= budget:
                return
            append_frame(buf, name.encode(), budget)
            append_flattened(buf, value[name], budget)


def flatten(value, budget=None) -> bytes:
    """The frames of a value, within budget bytes when one is given. A missing value has none."""
    buf = bytearray()
    append_flattened(buf, value, budget)
    return bytes(buf)


def first_content(items, roles):
    """The content of the first object of items whose role is one of roles."""
    if not isinstance(items, list):
        return None
    for item in items:
        if isinstance(item, dict) and item.get("role") in roles:
            return item.get("content")
    return None


def prompt_fields(path: str, body: dict):
    """The tools, system and user fields of a body, by the shape of its endpoint."""
    tools = body.get("tools")
    if path.endswith(CHAT_SUFFIX):
        messages = body.get("messages")
        return tools, first_content(messages, SYSTEM_ROLES), first_content(messages, USER_ROLES)
    if path.endswith(RESPONSES_SUFFIX):
        items = body.get("input")
        system = body.get("instructions")
        if system is None:
            system = first_content(items, SYSTEM_ROLES)
        user = items if is_string(items) else first_content(items, USER_ROLES)
        return tools, system, user
    return tools, None, body.get("prompt")


def cache_hints(root: str, path: str, body: dict, size: int) -> str:
    """The value of X-Tinfoil-Cache-Hints for a body of size bytes under the secret root."""
    key = derive(root, HINTS_KEY_INFO)

    def token(name: str, data: bytes) -> str:
        mac = hmac.new(key, name.encode() + b"\x00" + data, hashlib.sha256)
        return mac.digest()[:TOKEN_BYTES].hex()

    tools, system, user = prompt_fields(path, body)
    members = ["v=" + HINTS_VERSION, "p=" + token("p", b"")]
    cache_key = body.get("prompt_cache_key")
    if is_string(cache_key) and cache_key:
        members.append("k=" + token("k", cache_key.encode()))
    for name, value, budget in (("t", tools, FIELD_BUDGET), ("s", system, FIELD_BUDGET),
                                ("u", user, FIELD_BUDGET), ("c", user, None)):
        flat = flatten(value, budget)
        if flat:
            members.append(name + "=" + token(name, flat))
    members.append("n=" + str(size))
    return "; ".join(members)


def scoped(path: str) -> bool:
    return path.endswith((CHAT_SUFFIX, COMPLETIONS_SUFFIX, RESPONSES_SUFFIX))


def expected(route: str, path: str, body: bytes) -> dict:
    """What a client with the secret CLIENT_SECRET sends for a POST of body to path."""
    fields = parse(body) if scoped(path) else None
    if not isinstance(fields, dict):
        return {"accepted": True}
    caller = fields.get(SECRET_FIELD)
    root = caller if is_string(caller) and caller else CLIENT_SECRET
    sent = {"accepted": True,
            SECRET_FIELD: b64url(derive(root, SECRET_INFO)),
            SALT_FIELD: b64url(derive(root, SALT_INFO))}
    if route == GATEWAY:
        sent["cache_hints"] = cache_hints(root, path, fields, len(body))
    return sent


def canon(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


def chat(messages, **members) -> bytes:
    return canon({"model": MODEL, **members, "messages": messages})


def message(role: str, content) -> dict:
    return {"role": role, "content": content}


def function_tool(name: str, description: str) -> dict:
    return {"type": "function", "function": {
        "name": name, "description": description, "parameters": {"type": "object", "properties": {}}}}


# Every token, and each token alone.
def gateway_all_tokens():
    """A cache key, tools, a system message and a user message: every token. The tools flatten to
    the frames of n, 1.5, name, f, strict and true, 43 bytes: the names of an object in byte order."""
    return GATEWAY, CHAT_PATH, ALL_TOKENS_BODY


def gateway_first_message_past_budget():
    """A user message of 2000 bytes: u covers a frame of its first 1020 bytes, and c all of it."""
    return GATEWAY, CHAT_PATH, chat([message("user", LONG_MESSAGE)])


def gateway_partition_only():
    """No covered field: the version, the partition token and the size."""
    return GATEWAY, CHAT_PATH, chat([])


def gateway_prompt_cache_key_only():
    """A cache key and no other covered field. No size decides whether a request has hints."""
    return GATEWAY, CHAT_PATH, chat([], prompt_cache_key="spec")


def gateway_tools_only():
    """Tools alone."""
    return GATEWAY, CHAT_PATH, chat([], tools=[function_tool("lookup", "Look a word up.")])


def gateway_system_only():
    """A system message alone."""
    return GATEWAY, CHAT_PATH, chat([message("system", "sys")])


def gateway_first_message_only():
    """A user message alone: u and c, which cover the same frame."""
    return GATEWAY, CHAT_PATH, chat([message("user", "hello")])


# Fields that are missing, empty or of another shape.
def gateway_no_tools():
    """The body of gateway-all-tokens without its tools: t is left out, the other tokens are the same."""
    return GATEWAY, CHAT_PATH, chat([message("system", "sys"), message("user", "hello")], prompt_cache_key="spec")


def gateway_fields_that_flatten_to_nothing():
    """An empty cache key, empty tools and a null system content give no token."""
    return GATEWAY, CHAT_PATH, chat([message("system", None), message("user", "hello")],
                                    prompt_cache_key="", tools=[])


def gateway_cache_key_not_a_string():
    """A cache key that is a number gives no k."""
    return GATEWAY, CHAT_PATH, chat([message("user", "hello")], prompt_cache_key=7)


def gateway_empty_system_string():
    """An empty string flattens to a frame of length zero, 4 bytes, so it has a token."""
    return GATEWAY, CHAT_PATH, chat([message("system", ""), message("user", "hello")])


def gateway_developer_role():
    """A system message under the role developer: the s of gateway-all-tokens."""
    return GATEWAY, CHAT_PATH, chat([message("developer", "sys"), message("user", "hello")])


def gateway_later_turn():
    """A later turn of gateway-all-tokens, with another model and a sampling parameter: only n differs."""
    return GATEWAY, CHAT_PATH, canon({
        "temperature": 0.2, "model": "another-model", "prompt_cache_key": "spec",
        "tools": [{"name": "f", "n": 1.5, "strict": True}],
        "messages": [message("system", "sys"), message("user", "hello"),
                     message("assistant", "hi"), message("user", "and then?")]})


def gateway_content_parts():
    """A user message whose content is a list of parts: each part's names in byte order, text before type."""
    return GATEWAY, CHAT_PATH, chat([message("user", [{"type": "text", "text": "hello"},
                                                      {"type": "text", "text": "world"}])])


def gateway_numbers_as_written():
    """Numbers flatten as the tokens that the body writes: 1.50e0, and an integer past 2^53."""
    return GATEWAY, CHAT_PATH, (
        b'{"model":"test-model","tools":[{"name":"f","ratio":1.50e0,"seed":12345678901234567890}],'
        b'"messages":[{"role":"user","content":"hello"}]}')


# The budget of each field.
def gateway_tools_past_budget():
    """Tools that flatten to more than 1024 bytes. The budget ends inside the second tool, and the
    system and user messages keep the tokens of gateway-all-tokens: each field has its own budget."""
    tools = [function_tool(f"lookup_{i}", f"Look a word up in dictionary {i}. " * 16) for i in range(3)]
    return GATEWAY, CHAT_PATH, chat([message("system", "sys"), message("user", "hello")], tools=tools)


def gateway_system_past_budget():
    """A system message of 3000 bytes: s covers a frame of its first 1020 bytes."""
    return GATEWAY, CHAT_PATH, chat([message("system", "rule " * 600), message("user", "hello")])


def gateway_cut_inside_a_character():
    """The budget ends after the first of the two bytes of a character: the cut is in bytes."""
    return GATEWAY, CHAT_PATH, chat([message("user", "a" * 1019 + "é" + "z")])


def gateway_budget_ends_after_a_frame():
    """A first frame that leaves 4 bytes of the budget: u has no second frame, not even an empty one."""
    return GATEWAY, COMPLETIONS_PATH, canon({"model": MODEL, "prompt": ["a" * 1016, "b"]})


def gateway_budget_cuts_a_second_frame():
    """A first frame that leaves 5 bytes of the budget: u has a second frame of one byte."""
    return GATEWAY, COMPLETIONS_PATH, canon({"model": MODEL, "prompt": ["a" * 1015, "bc"]})


# The other endpoints.
def gateway_completions():
    """A completions body: the prompt is the user field, and there is no system field."""
    return GATEWAY, COMPLETIONS_PATH, canon({"model": MODEL, "prompt": "hello"})


def gateway_responses_instructions():
    """A responses body with instructions and a developer item: the instructions are the system field."""
    return GATEWAY, RESPONSES_PATH, canon({
        "model": MODEL, "instructions": "sys",
        "input": [message("developer", "other"), message("user", "hello")]})


def gateway_responses_developer_item():
    """A responses body without instructions: the first developer item of input is the system field."""
    return GATEWAY, RESPONSES_PATH, canon({
        "model": MODEL, "input": [message("developer", "sys"), message("user", "hello")]})


def gateway_responses_system_item():
    """A responses body whose instructions are null: the first system item of input is the system field."""
    return GATEWAY, RESPONSES_PATH, canon({
        "model": MODEL, "instructions": None,
        "input": [message("user", "hello"), message("system", "sys"), message("developer", "other")]})


def gateway_responses_string_input():
    """A responses body whose input is a string: it is the user field."""
    return GATEWAY, RESPONSES_PATH, canon({"model": MODEL, "input": "hello"})


def gateway_path_prefix():
    """An endpoint under a path prefix and without /v1 is matched by its suffix."""
    return GATEWAY, "/proxy/chat/completions", chat([message("user", "hello")])


# The cache members that a caller wrote into the body.
def gateway_body_secret():
    """A user_cache_secret in the body is the request's secret: both members and every token derive
    from it, and it is replaced. n is the size of the body as the caller wrote it."""
    return GATEWAY, CHAT_PATH, chat([message("user", "hello")], user_cache_secret=CALLER_SECRET)


def gateway_body_secret_empty():
    """An empty user_cache_secret in the body: the client's secret is used."""
    return GATEWAY, CHAT_PATH, chat([message("user", "hello")], user_cache_secret="")


def gateway_body_secret_not_a_string():
    """A user_cache_secret that is not a string: the client's secret is used, and the member is replaced."""
    return GATEWAY, CHAT_PATH, chat([message("user", "hello")], user_cache_secret=7)


def gateway_body_cache_salt():
    """A cache_salt in the body is replaced by the derived one."""
    return GATEWAY, CHAT_PATH, chat([message("user", "hello")], cache_salt="caller-salt")


# Requests that the client does not scope.
def gateway_embeddings():
    """An endpoint that is not scoped: the body is sent as it is, without the header."""
    return GATEWAY, EMBEDDINGS_PATH, canon({"model": MODEL, "input": "hello", "user_cache_secret": CALLER_SECRET})


def gateway_body_not_an_object():
    """A body that is not a JSON object is sent as it is, without the header."""
    return GATEWAY, CHAT_PATH, b'["hello"]'


# The router route: the same body members, and no header.
def router_all_fields():
    """The body of gateway-all-tokens through a router client."""
    return ROUTER, CHAT_PATH, ALL_TOKENS_BODY


def router_body_secret():
    """A user_cache_secret in the body through a router client: both members derive from it."""
    return ROUTER, CHAT_PATH, chat([message("user", "hello")], user_cache_secret=CALLER_SECRET)


def router_embeddings():
    """An endpoint that is not scoped, through a router client."""
    return ROUTER, EMBEDDINGS_PATH, canon({"model": MODEL, "input": "hello"})


VECTORS = {
    "gateway-all-tokens": gateway_all_tokens,
    "gateway-first-message-past-budget": gateway_first_message_past_budget,
    "gateway-partition-only": gateway_partition_only,
    "gateway-prompt-cache-key-only": gateway_prompt_cache_key_only,
    "gateway-tools-only": gateway_tools_only,
    "gateway-system-only": gateway_system_only,
    "gateway-first-message-only": gateway_first_message_only,
    "gateway-no-tools": gateway_no_tools,
    "gateway-fields-that-flatten-to-nothing": gateway_fields_that_flatten_to_nothing,
    "gateway-cache-key-not-a-string": gateway_cache_key_not_a_string,
    "gateway-empty-system-string": gateway_empty_system_string,
    "gateway-developer-role": gateway_developer_role,
    "gateway-later-turn": gateway_later_turn,
    "gateway-content-parts": gateway_content_parts,
    "gateway-numbers-as-written": gateway_numbers_as_written,
    "gateway-tools-past-budget": gateway_tools_past_budget,
    "gateway-system-past-budget": gateway_system_past_budget,
    "gateway-cut-inside-a-character": gateway_cut_inside_a_character,
    "gateway-budget-ends-after-a-frame": gateway_budget_ends_after_a_frame,
    "gateway-budget-cuts-a-second-frame": gateway_budget_cuts_a_second_frame,
    "gateway-completions": gateway_completions,
    "gateway-responses-instructions": gateway_responses_instructions,
    "gateway-responses-developer-item": gateway_responses_developer_item,
    "gateway-responses-system-item": gateway_responses_system_item,
    "gateway-responses-string-input": gateway_responses_string_input,
    "gateway-path-prefix": gateway_path_prefix,
    "gateway-body-secret": gateway_body_secret,
    "gateway-body-secret-empty": gateway_body_secret_empty,
    "gateway-body-secret-not-a-string": gateway_body_secret_not_a_string,
    "gateway-body-cache-salt": gateway_body_cache_salt,
    "gateway-embeddings": gateway_embeddings,
    "gateway-body-not-an-object": gateway_body_not_an_object,
    "router-all-fields": router_all_fields,
    "router-body-secret": router_body_secret,
    "router-embeddings": router_embeddings,
}


def fixture(fid: str, route: str, path: str, body: bytes) -> dict:
    return {
        "id": fid,
        "stage": STAGE,
        "input": {
            "schema_version": "1",
            "route": route,
            "user_cache_secret": CLIENT_SECRET,
            "request_path": path,
            "request_body_b64": base64.b64encode(body).decode(),
        },
        "expected": expected(route, path, body),
    }


def main():
    fixtures = {fid: fixture(fid, *vector()) for fid, vector in VECTORS.items()}
    for fid, answer in KNOWN_ANSWERS.items():
        got = {member: fixtures[fid]["expected"].get(member) for member in answer}
        if got != answer:
            raise SystemExit(f"{fid}: derived {got}, the known answer is {answer}")
    os.makedirs(OUT_DIR, exist_ok=True)
    for fid, f in fixtures.items():
        with open(OUT_DIR / (fid + ".json"), "w") as fh:
            fh.write(json.dumps(f, indent=2) + "\n")
    print(f"wrote {len(fixtures)} cache-scope fixtures to {OUT_DIR.relative_to(REPO_ROOT)}/")


if __name__ == "__main__":
    main()
