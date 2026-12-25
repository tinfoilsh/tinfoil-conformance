#!/usr/bin/env python3
"""Generate the cache-scope fixtures (vectors/v3/cache-scope/) for the
`client-scope-cache` stage (CONFORMANCE_ADAPTER_SPEC §2.4).

A client scopes the prompt cache of a POST to chat completions, completions or
responses. It derives two values from the request's cache secret and writes
them into the body as `user_cache_secret` and `cache_salt`, and a gateway
client adds the `X-Tinfoil-Cache-Hints` header: keyed tokens of the body's
tools, system prompt and first user message, two flags and the size of the
prompt's text. The derivations are those of the client specification. The
flattening, the sizes and the test of a later turn are those of the inference
router (`flattenValue`, `valueLen`, `textLen` and `laterTurn` of `cacheroute`
in tinfoilsh/confidential-model-router), the flattening here with a budget of
its own for each field. A gateway client's request that is not scoped and
names a model carries the empty hint: the token of the client's secret and the
size of the body.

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
# Bytes of flattening of the first user message that the conversation token
# covers, before the length of the whole message.
CONVERSATION_BUDGET = 16 * FIELD_BUDGET
# A frame is a 4-byte big-endian length before its content.
FRAME_HEADER_BYTES = 4
# Flattened bytes of the tools and the system prompt together from which they
# fill one budget: a flattening that fills its budget may end one frame header
# short of it.
SHARED_PREFIX_BYTES = FIELD_BUDGET - FRAME_HEADER_BYTES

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
# What the model wrote in a history: a message under this role, or an item of
# one of these types.
MODEL_ROLE = "assistant"
MODEL_ITEM_TYPES = ("function_call", "reasoning")

CLIENT_SECRET = "test-secret"
CALLER_SECRET = "caller-secret"
MODEL = "test-model"

ALL_TOKENS_BODY = (
    b'{"model":"test-model","prompt_cache_key":"spec",'
    b'"tools":[{"strict":true,"name":"f","n":1.5}],'
    b'"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}')
LONG_MESSAGE = "word " * 400
VERY_LONG_MESSAGE = "word " * 4000
INLINE_IMAGE_PREFIX = "data:image/png;base64,"
INLINE_IMAGE_URL_BYTES = 3000
TOOL_ARGUMENTS = '{"word":"cache"}'
TOOL_OUTPUT = "a store of results"
FUNCTION_CALL_ITEM = {"type": "function_call", "call_id": "call_1", "name": "lookup", "arguments": TOOL_ARGUMENTS}

# Answers computed independently of this generator, by fixture id.
KNOWN_ANSWERS = {
    "gateway-all-tokens": {
        SECRET_FIELD: "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4",
        SALT_FIELD: "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes",
        "cache_hints": "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; k=51bdb59471bd66de059ebb31078d37a3; "
                       "t=6d8e0eab54c5877e6fddf427d0ad6bc0; s=f182391294f72c108830a4841b5eecc1; "
                       "u=547ca5cd239b55d21b629ae556826be4; c=4e84d293459efbb1816bd017270502cc; "
                       "w=0; h=0; n=9",
    },
    "gateway-first-message-past-budget": {
        SECRET_FIELD: "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4",
        SALT_FIELD: "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes",
        "cache_hints": "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; u=5e9ba26abd879cd7f132ab411c54cb89; "
                       "c=0cee1ab4509002beb63336f382c086db; w=0; h=0; n=2000",
    },
    "gateway-later-turn-long-system": {
        "cache_hints": "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; s=71840e758bdcc92cb31ab96007aebe89; "
                       "u=547ca5cd239b55d21b629ae556826be4; c=4e84d293459efbb1816bd017270502cc; "
                       "w=1; h=1; n=2011",
    },
    "gateway-first-message-over-16k": {
        "cache_hints": "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; u=5e9ba26abd879cd7f132ab411c54cb89; "
                       "c=efdd3a1b9358c2931a88922ee0c61b30; w=0; h=0; n=20000",
    },
    "gateway-empty-hint": {
        "cache_hints": "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; n=38",
    },
    "gateway-embeddings": {
        "cache_hints": "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; n=74",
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


def frame(content: bytes) -> bytes:
    return len(content).to_bytes(FRAME_HEADER_BYTES, "big") + content


def append_frame(buf: bytearray, content: bytes, budget: int):
    """Append the length of content and content, cut to what the budget leaves."""
    room = budget - len(buf) - FRAME_HEADER_BYTES
    if room <= 0:
        return
    buf += frame(content[:room])


def append_flattened(buf: bytearray, value, budget: int):
    if len(buf) >= budget:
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
            if len(buf) >= budget:
                return
            append_frame(buf, name.encode(), budget)
            append_flattened(buf, value[name], budget)


def flatten(value, budget: int) -> bytes:
    """The frames of a value, within budget bytes. A missing value has none."""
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


def continues_stored_response(path: str, body: dict) -> bool:
    """Whether a responses body continues a response that the server stored."""
    return path.endswith(RESPONSES_SUFFIX) and body.get("previous_response_id") is not None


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
        if continues_stored_response(path, body):
            # The input holds the latest turn and not the first.
            return tools, system, None
        user = items if is_string(items) else first_content(items, USER_ROLES)
        return tools, system, user
    # A bare prompt opens no conversation: it stands in the system prompt's place.
    return tools, body.get("prompt"), None


def strings_len(value) -> int:
    """The bytes of every string in a value. Names of members and numbers do not count."""
    if is_string(value):
        return len(value.encode())
    if isinstance(value, list):
        return sum(strings_len(element) for element in value)
    if isinstance(value, dict):
        return sum(strings_len(element) for element in value.values())
    return 0


def text_len(value) -> int:
    """The text of a message content or of a tool output: a string, or the text members of its parts."""
    if is_string(value):
        return len(value.encode())
    if isinstance(value, list):
        return sum(strings_len(part.get("text")) for part in value if isinstance(part, dict))
    return 0


def items_text_len(items) -> int:
    """The text of a list of messages or input items, and every string of another value."""
    if not isinstance(items, list):
        return strings_len(items)
    return sum(text_len(item.get("content")) + strings_len(item.get("tool_calls"))
               + strings_len(item.get("arguments")) + text_len(item.get("output"))
               for item in items if isinstance(item, dict))


def prompt_text_len(path: str, body: dict) -> int:
    """The size of the text of a prompt. Inline images, audio and files do not count."""
    size = strings_len(body.get("tools"))
    if path.endswith(CHAT_SUFFIX):
        return size + items_text_len(body.get("messages"))
    if path.endswith(RESPONSES_SUFFIX):
        return size + strings_len(body.get("instructions")) + items_text_len(body.get("input"))
    return size + strings_len(body.get("prompt"))


def continues_conversation(path: str, body: dict) -> bool:
    """Whether the history of a body holds something that the model wrote, or the body continues
    a stored response. The history is the input of a responses body and the messages of any other."""
    if continues_stored_response(path, body):
        return True
    history = body.get("input") if path.endswith(RESPONSES_SUFFIX) else body.get("messages")
    if not isinstance(history, list):
        return False
    return any(isinstance(item, dict)
               and (item.get("role") == MODEL_ROLE or item.get("type") in MODEL_ITEM_TYPES)
               for item in history)


def hint_tokens(root: str):
    """The function that gives a hint member its token under the secret root."""
    key = derive(root, HINTS_KEY_INFO)

    def token(name: str, data: bytes) -> str:
        mac = hmac.new(key, name.encode() + b"\x00" + data, hashlib.sha256)
        return mac.digest()[:TOKEN_BYTES].hex()

    return token


def cache_hints(root: str, path: str, body: dict) -> str:
    """The value of X-Tinfoil-Cache-Hints for a body under the secret root."""
    token = hint_tokens(root)
    tools, system, user = prompt_fields(path, body)
    flat_tools, flat_system = flatten(tools, FIELD_BUDGET), flatten(system, FIELD_BUDGET)
    conversation = flatten(user, CONVERSATION_BUDGET)
    if conversation:
        conversation += frame(str(strings_len(user)).encode())
    members = ["v=" + HINTS_VERSION, "p=" + token("p", b"")]
    cache_key = body.get("prompt_cache_key")
    if is_string(cache_key) and cache_key:
        members.append("k=" + token("k", cache_key.encode()))
    for name, data in (("t", flat_tools), ("s", flat_system),
                       ("u", flatten(user, FIELD_BUDGET)), ("c", conversation)):
        if data:
            members.append(name + "=" + token(name, data))
    shared_prefix = len(flat_tools) + len(flat_system) >= SHARED_PREFIX_BYTES
    members.append("w=" + str(int(shared_prefix)))
    members.append("h=" + str(int(continues_conversation(path, body))))
    members.append("n=" + str(prompt_text_len(path, body)))
    return "; ".join(members)


def empty_hint(root: str, size: int) -> str:
    """The value of X-Tinfoil-Cache-Hints for a request of size bytes that is not scoped: the
    partition of the secret root, and nothing of a prompt."""
    return "; ".join(["v=" + HINTS_VERSION, "p=" + hint_tokens(root)("p", b""), "n=" + str(size)])


def scoped(path: str) -> bool:
    return path.endswith((CHAT_SUFFIX, COMPLETIONS_SUFFIX, RESPONSES_SUFFIX))


def expected(route: str, path: str, body: bytes) -> dict:
    """What a client with the secret CLIENT_SECRET sends for a POST of body to path."""
    fields = parse(body)
    if not isinstance(fields, dict):
        return {"accepted": True}
    if not scoped(path):
        sent = {"accepted": True}
        # A gateway client names the model of a body that has one, and only then adds its hints.
        if route == GATEWAY and is_string(fields.get("model")):
            sent["cache_hints"] = empty_hint(CLIENT_SECRET, len(body))
        return sent
    caller = fields.get(SECRET_FIELD)
    root = caller if is_string(caller) and caller else CLIENT_SECRET
    sent = {"accepted": True,
            SECRET_FIELD: b64url(derive(root, SECRET_INFO)),
            SALT_FIELD: b64url(derive(root, SALT_INFO))}
    if route == GATEWAY:
        sent["cache_hints"] = cache_hints(root, path, fields)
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
    """A user message of 2000 bytes: u covers a frame of its first 1020 bytes, and c all of it
    and then its length."""
    return GATEWAY, CHAT_PATH, chat([message("user", LONG_MESSAGE)])


def gateway_partition_only():
    """No covered field: the version, the partition token, the two flags and a size of zero."""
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
    """A user message alone: u and c, which cover the same frame, c with the message's length after it."""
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


def gateway_empty_user_string():
    """An empty user message has both of its tokens: u covers a frame of length zero, and c that
    frame and a length of 0."""
    return GATEWAY, CHAT_PATH, chat([message("user", "")])


def gateway_developer_role():
    """A system message under the role developer: the s of gateway-all-tokens."""
    return GATEWAY, CHAT_PATH, chat([message("developer", "sys"), message("user", "hello")])


def gateway_later_turn():
    """A later turn of gateway-all-tokens, with another model and a sampling parameter: h is 1 for
    the assistant message, and only h and n differ."""
    return GATEWAY, CHAT_PATH, canon({
        "temperature": 0.2, "model": "another-model", "prompt_cache_key": "spec",
        "tools": [{"name": "f", "n": 1.5, "strict": True}],
        "messages": [message("system", "sys"), message("user", "hello"),
                     message("assistant", "hi"), message("user", "and then?")]})


def gateway_content_parts():
    """A user message whose content is a list of parts: each part's names in byte order, text before type."""
    return GATEWAY, CHAT_PATH, chat([message("user", [{"type": "text", "text": "hello"},
                                                      {"type": "text", "text": "world"}])])


def gateway_later_turn_long_system():
    """A later turn under a system message of 2000 bytes, which fills its budget: w and h are 1."""
    return GATEWAY, CHAT_PATH, chat([message("system", "a" * 2000), message("user", "hello"),
                                     message("assistant", "hi"), message("user", "more")])


def gateway_inline_image():
    """A user message of a text part and an image part whose data URL has 3000 bytes: u and c
    cover both parts, and n counts the text part alone."""
    image = INLINE_IMAGE_PREFIX + "A" * (INLINE_IMAGE_URL_BYTES - len(INLINE_IMAGE_PREFIX))
    return GATEWAY, CHAT_PATH, chat([message("user", [{"type": "text", "text": "what is this"},
                                                      {"type": "image_url", "image_url": {"url": image}}])])


def gateway_tool_calls():
    """An assistant message that calls a tool, and the tool's answer: n counts every string of
    the call, its arguments among them, and the content of the tool message."""
    call = {"id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": TOOL_ARGUMENTS}}
    return GATEWAY, CHAT_PATH, chat([
        message("user", "hello"),
        {"role": "assistant", "content": None, "tool_calls": [call]},
        {"role": "tool", "tool_call_id": "call_1", "content": TOOL_OUTPUT}])


def gateway_messages_not_an_array():
    """Messages that are one object and not an array: no system or user field and no history, so
    h is 0 under any role, and n counts every string of the object."""
    return GATEWAY, CHAT_PATH, canon({"model": MODEL, "messages": message("assistant", "hello")})


def gateway_numbers_as_written():
    """Numbers flatten as the tokens that the body writes: 1.50e0, and an integer past 2^53."""
    return GATEWAY, CHAT_PATH, (
        b'{"model":"test-model","tools":[{"name":"f","ratio":1.50e0,"seed":12345678901234567890}],'
        b'"messages":[{"role":"user","content":"hello"}]}')


# The budget of each field.
def shared_prefix(size: int) -> bytes:
    """A chat body whose tools and system message flatten to size bytes together."""
    tools = [function_tool("lookup", "Look a word up.")]
    system = "s" * (size - len(flatten(tools, FIELD_BUDGET)) - FRAME_HEADER_BYTES)
    return chat([message("system", system), message("user", "hello")], tools=tools)


def gateway_shared_prefix_1019_bytes():
    """Tools and a system message that flatten to 1019 bytes together, one short of filling a
    budget: w is 0."""
    return GATEWAY, CHAT_PATH, shared_prefix(SHARED_PREFIX_BYTES - 1)


def gateway_shared_prefix_1020_bytes():
    """Tools and a system message that flatten to 1020 bytes together: w is 1."""
    return GATEWAY, CHAT_PATH, shared_prefix(SHARED_PREFIX_BYTES)


def gateway_first_message_over_16k():
    """A user message of 20000 bytes: c covers a frame of its first 16380 bytes and then its length."""
    return GATEWAY, CHAT_PATH, chat([message("user", VERY_LONG_MESSAGE)])


def gateway_first_message_over_16k_longer():
    """The user message of gateway-first-message-over-16k with 5 more bytes at its end, past what
    c covers: the same u, and another c for the length alone."""
    return GATEWAY, CHAT_PATH, chat([message("user", VERY_LONG_MESSAGE + "word ")])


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
    """A first frame that leaves 4 bytes of the budget: s has no second frame, not even an empty one.
    Its 1020 bytes fill the budget, so w is 1."""
    return GATEWAY, COMPLETIONS_PATH, canon({"model": MODEL, "prompt": ["a" * 1016, "b"]})


def gateway_budget_cuts_a_second_frame():
    """A first frame that leaves 5 bytes of the budget: s has a second frame of one byte."""
    return GATEWAY, COMPLETIONS_PATH, canon({"model": MODEL, "prompt": ["a" * 1015, "bc"]})


# The other endpoints.
def gateway_completions():
    """A completions body: the prompt is the system field, and there is no user field."""
    return GATEWAY, COMPLETIONS_PATH, canon({"model": MODEL, "prompt": "hello"})


def gateway_completions_cache_key():
    """A completions body with a cache key: k and s, and still neither u nor c."""
    return GATEWAY, COMPLETIONS_PATH, canon({"model": MODEL, "prompt": "Once upon a time", "prompt_cache_key": "k1"})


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


def gateway_responses_previous_response():
    """A responses body that continues a stored response: its input is the latest turn, so there
    is neither u nor c, and h is 1."""
    return GATEWAY, RESPONSES_PATH, canon({
        "model": MODEL, "instructions": "be brief", "input": [message("user", "hi")],
        "previous_response_id": "resp_1"})


def gateway_responses_previous_response_null():
    """A previous_response_id that is null continues nothing: u, c and h are those of a first turn."""
    return GATEWAY, RESPONSES_PATH, canon({
        "model": MODEL, "instructions": "be brief", "input": [message("user", "hi")],
        "previous_response_id": None})


def gateway_responses_function_call_item():
    """An input with a function_call item: h is 1, and n counts the item's arguments and not its
    name or its call id."""
    return GATEWAY, RESPONSES_PATH, canon({"model": MODEL, "input": [message("user", "hello"), FUNCTION_CALL_ITEM]})


def gateway_responses_tool_output():
    """An input with a function call and its output: n counts the output."""
    return GATEWAY, RESPONSES_PATH, canon({"model": MODEL, "input": [
        message("user", "hello"), FUNCTION_CALL_ITEM,
        {"type": "function_call_output", "call_id": "call_1", "output": TOOL_OUTPUT}]})


def gateway_responses_reasoning_item():
    """An input with a reasoning item: h is 1, and n counts nothing of the item."""
    return GATEWAY, RESPONSES_PATH, canon({"model": MODEL, "input": [
        message("user", "hello"),
        {"type": "reasoning", "summary": [{"type": "summary_text", "text": "The user greets."}]}]})


def gateway_path_prefix():
    """An endpoint under a path prefix and without /v1 is matched by its suffix."""
    return GATEWAY, "/proxy/chat/completions", chat([message("user", "hello")])


# The cache members that a caller wrote into the body.
def gateway_body_secret():
    """A user_cache_secret in the body is the request's secret: both members and every token derive
    from it, and it is replaced."""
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
def gateway_empty_hint():
    """An endpoint that is not scoped: the body is sent as it is, with the empty hint, whose n is
    the 38 bytes of the body."""
    return GATEWAY, EMBEDDINGS_PATH, canon({"model": MODEL, "input": "hello"})


def gateway_embeddings():
    """A user_cache_secret in a body that is not scoped stays as it is, and is not the secret of
    the empty hint: p is the token of the client's secret."""
    return GATEWAY, EMBEDDINGS_PATH, canon({"model": MODEL, "input": "hello", "user_cache_secret": CALLER_SECRET})


def gateway_body_not_an_object():
    """A body that is not a JSON object is sent as it is. It names no model, so it has no header,
    not even the empty hint."""
    return GATEWAY, CHAT_PATH, b'["hello"]'


# The router route: the same body members, and no header.
def router_all_fields():
    """The body of gateway-all-tokens through a router client."""
    return ROUTER, CHAT_PATH, ALL_TOKENS_BODY


def router_body_secret():
    """A user_cache_secret in the body through a router client: both members derive from it."""
    return ROUTER, CHAT_PATH, chat([message("user", "hello")], user_cache_secret=CALLER_SECRET)


def router_embeddings():
    """An endpoint that is not scoped, through a router client: no header."""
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
    "gateway-empty-user-string": gateway_empty_user_string,
    "gateway-developer-role": gateway_developer_role,
    "gateway-later-turn": gateway_later_turn,
    "gateway-content-parts": gateway_content_parts,
    "gateway-later-turn-long-system": gateway_later_turn_long_system,
    "gateway-inline-image": gateway_inline_image,
    "gateway-tool-calls": gateway_tool_calls,
    "gateway-messages-not-an-array": gateway_messages_not_an_array,
    "gateway-numbers-as-written": gateway_numbers_as_written,
    "gateway-shared-prefix-1019-bytes": gateway_shared_prefix_1019_bytes,
    "gateway-shared-prefix-1020-bytes": gateway_shared_prefix_1020_bytes,
    "gateway-first-message-over-16k": gateway_first_message_over_16k,
    "gateway-first-message-over-16k-longer": gateway_first_message_over_16k_longer,
    "gateway-tools-past-budget": gateway_tools_past_budget,
    "gateway-system-past-budget": gateway_system_past_budget,
    "gateway-cut-inside-a-character": gateway_cut_inside_a_character,
    "gateway-budget-ends-after-a-frame": gateway_budget_ends_after_a_frame,
    "gateway-budget-cuts-a-second-frame": gateway_budget_cuts_a_second_frame,
    "gateway-completions": gateway_completions,
    "gateway-completions-cache-key": gateway_completions_cache_key,
    "gateway-responses-instructions": gateway_responses_instructions,
    "gateway-responses-developer-item": gateway_responses_developer_item,
    "gateway-responses-system-item": gateway_responses_system_item,
    "gateway-responses-string-input": gateway_responses_string_input,
    "gateway-responses-previous-response": gateway_responses_previous_response,
    "gateway-responses-previous-response-null": gateway_responses_previous_response_null,
    "gateway-responses-function-call-item": gateway_responses_function_call_item,
    "gateway-responses-tool-output": gateway_responses_tool_output,
    "gateway-responses-reasoning-item": gateway_responses_reasoning_item,
    "gateway-path-prefix": gateway_path_prefix,
    "gateway-body-secret": gateway_body_secret,
    "gateway-body-secret-empty": gateway_body_secret_empty,
    "gateway-body-secret-not-a-string": gateway_body_secret_not_a_string,
    "gateway-body-cache-salt": gateway_body_cache_salt,
    "gateway-empty-hint": gateway_empty_hint,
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
