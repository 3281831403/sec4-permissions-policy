from permpol import (
    build_header,
    check_feature,
    check_sources,
    header_batch,
    parse_header,
)

POLICY = {
    "supported": {"camera", "microphone", "geolocation", "fullscreen", "payment", "usb"},
    "allowed": {"self", "https://app.example"},
    "frame_inherit": "deny",
}


def test_parse_header_exposes_declarations_and_defaults() -> None:
    parsed = parse_header('camera=(), microphone=(self "https://app.example")')

    assert parsed["features"]["camera"] == []
    assert parsed["features"]["microphone"] == ["self", "https://app.example"]
    assert parsed["default"] == "deny"
    assert parsed["frame_inherit"] == "deny"


def test_check_feature_normalizes_names() -> None:
    assert check_feature("Camera", POLICY) is True
    assert check_feature(" MICROPHONE ", POLICY) is True
    assert check_feature("display-capture", POLICY) is False


def test_check_sources_requires_exact_https_origins() -> None:
    allowed = {"https://app.example"}

    assert check_sources(["https://app.example"], allowed) is True
    assert check_sources(["https://evil.app.example"], allowed) is False
    assert check_sources(["http://app.example"], allowed) is False
    assert check_sources(["*"], allowed) is False


def test_build_header_keeps_explicit_denials() -> None:
    spec = {"camera": [], "microphone": ["self", "https://app.example"]}

    assert build_header(spec, POLICY) == 'camera=(), microphone=(self "https://app.example")'


def test_header_batch_keeps_two_responses_independent() -> None:
    responses = [
        {"id": "first", "header": "camera=()"},
        {"id": "second", "header": "microphone=()"},
    ]

    result = header_batch(responses, POLICY)

    assert set(result["first"]["features"]) == {"camera"}
    assert set(result["second"]["features"]) == {"microphone"}