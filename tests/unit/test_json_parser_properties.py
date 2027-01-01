"""Property-based tests: the parser never crashes and agrees with :mod:`json` on valid JSON."""

from __future__ import annotations

import json

from hypothesis import given, settings
from hypothesis import strategies as st

from agentshield.errors import JSONParseError
from agentshield.parsing import JSONValue, escape_pointer_token, parse_json

# Escaped lone surrogates deliberately decode to U+FFFD (unlike json), so exclude them here;
# that behaviour has its own example-based test.
_text = st.text(alphabet=st.characters(exclude_categories=("Cs",)))

json_values: st.SearchStrategy[JSONValue] = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | _text,
    lambda children: (
        st.lists(children, max_size=5)
        | st.dictionaries(
            st.text(alphabet=st.characters(exclude_categories=("Cs",)), max_size=8),
            children,
            max_size=5,
        )
    ),
    max_leaves=30,
)

# Characters that matter to the grammar, so random text often gets deep into the parser.
json_alphabet = st.sampled_from([*'{}[]:,"\\/*-+.0123456789eEtrufalsn \t\r\n', "é"])


def _pointers(value: JSONValue, prefix: str = "") -> set[str]:
    found = {prefix}
    if isinstance(value, dict):
        for key, child in value.items():
            found |= _pointers(child, f"{prefix}/{escape_pointer_token(key)}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found |= _pointers(child, f"{prefix}/{index}")
    return found


def _parse_or_structured_error(source: str | bytes) -> None:
    error: JSONParseError | None = None
    try:
        parse_json(source)
    except JSONParseError as exc:  # the only exception allowed to escape
        error = exc
    if error is not None:
        assert error.reason in {"syntax", "too-large", "too-deep", "encoding"}
        assert error.message


@settings(deadline=None)
@given(st.text())
def test_random_text_never_crashes(text: str) -> None:
    _parse_or_structured_error(text)


@settings(deadline=None)
@given(st.text(alphabet=json_alphabet, max_size=60))
def test_random_json_like_text_never_crashes(text: str) -> None:
    _parse_or_structured_error(text)


@settings(deadline=None)
@given(st.binary())
def test_random_bytes_never_crash(data: bytes) -> None:
    _parse_or_structured_error(data)


@settings(deadline=None)
@given(json_values, st.sampled_from([None, 0, 2, "\t"]), st.booleans())
def test_agrees_with_stdlib_and_locates_every_value(
    value: JSONValue, indent: int | str | None, ensure_ascii: bool
) -> None:
    text = json.dumps(value, indent=indent, ensure_ascii=ensure_ascii)
    doc = parse_json(text)
    assert doc.value == json.loads(text)
    assert doc.issues == ()
    assert set(doc.locations) == _pointers(doc.value)
    for loc in doc.locations.values():
        # Each recorded span covers exactly the serialized value it names.
        assert 0 <= loc.value.start.offset < loc.value.end.offset <= len(text)
    for pointer, loc in doc.locations.items():
        if pointer:
            fragment = text[loc.value.start.offset : loc.value.end.offset]
            parent_free = json.loads(fragment)
            assert parent_free == _resolve(doc.value, pointer)


def _resolve(value: JSONValue, pointer: str) -> JSONValue:
    for raw in pointer.split("/")[1:]:
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(value, list):
            value = value[int(token)]
        else:
            assert isinstance(value, dict)
            value = value[token]
    return value
