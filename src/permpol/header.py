"""Pure helpers for reading and validating Permissions Policy headers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

SUPPORTED_FEATURES = frozenset(
    {
        "camera",
        "microphone",
        "geolocation",
        "fullscreen",
        "payment",
        "usb",
    }
)


def _clean_token(value: Any) -> str:
    text = str(value).strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1].strip()
    return text


def _source_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = _clean_token(value)
        return [text] if text else []
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_clean_token(item) for item in value if _clean_token(item)]
    return []


def _policy_supported(policy: Any) -> set[str]:
    raw = SUPPORTED_FEATURES
    if isinstance(policy, Mapping):
        raw = policy.get("supported", SUPPORTED_FEATURES)
    if isinstance(raw, str):
        raw = [raw]
    return {str(item).strip().lower() for item in raw if str(item).strip()}


def _policy_allowed(policy: Any) -> set[str]:
    raw: Any = ()
    if isinstance(policy, Mapping):
        raw = policy.get("allowed", policy.get("sources", ()))
    return set(_source_list(raw))


def _features_from_spec(spec: Any) -> dict[Any, Any]:
    if not isinstance(spec, Mapping):
        return {}
    nested = spec.get("features")
    if isinstance(nested, Mapping):
        return dict(nested)
    return {
        key: value
        for key, value in spec.items()
        if key not in {"default", "frame_inherit"}
    }


def _parse_allowlist(raw: str) -> list[str]:
    text = raw.strip()
    if not text:
        return []
    if text == "*":
        return ["*"]
    if text.startswith("("):
        text = text[1:]
    if text.endswith(")"):
        text = text[:-1]
    return [_clean_token(part) for part in text.split() if _clean_token(part)]


def _normalize_origin(value: Any) -> str:
    text = _clean_token(value).lower()
    if text == "self":
        return "self"
    return text.rstrip("/")


def parse_header(value: str) -> dict:
    """Parse a Permissions Policy header value into features and defaults."""
    if not isinstance(value, str):
        value = "" if value is None else str(value)

    features: dict[str, list[str]] = {}
    default = "deny"
    frame_inherit = "deny"

    for raw_item in value.split(","):
        item = raw_item.strip()
        if not item:
            continue
        name, separator, tail = item.partition("=")
        feature = name.strip().lower()
        if not feature or feature not in SUPPORTED_FEATURES:
            continue
        sources = _parse_allowlist(tail) if separator else []
        features[feature] = sources

    return {
        "features": features,
        "default": default,
        "frame_inherit": frame_inherit,
    }


def check_feature(name: str, policy: Any) -> bool:
    """Return whether a feature is supported by the policy."""
    supported = _policy_supported(policy)
    return str(name).strip().lower() in supported


def check_sources(sources: Any, allowed: Any) -> bool:
    """Return whether every source in an allowlist is allowed."""
    requested = _source_list(sources)
    if not requested:
        return True

    allowed_origins = {_normalize_origin(item) for item in _source_list(allowed)}
    for source in requested:
        text = _clean_token(source)
        if not text or text == "*":
            return False
        origin = _normalize_origin(text)
        if origin != "self" and not origin.startswith("https://"):
            return False
        if origin not in allowed_origins:
            return False
    return True


def check_default(parsed: Any) -> bool:
    """Return whether undeclared features are denied by default."""
    if not isinstance(parsed, Mapping):
        return False
    return str(parsed.get("default", "allow")).strip().lower() == "deny"


def check_frame_inherit(parsed: Any, policy: Any) -> bool:
    """Return whether subframe inheritance is explicitly closed."""
    if not isinstance(parsed, Mapping):
        return False
    required = "deny"
    if isinstance(policy, Mapping):
        required = str(policy.get("frame_inherit", "deny")).strip().lower()
    declared = str(parsed.get("frame_inherit", "allow")).strip().lower()
    return required == "deny" and declared == "deny"


def _format_source(source: str) -> str:
    if source in {"self", "*"}:
        return source
    return f'"{source}"'


def build_header(spec: Any, policy: Any) -> str:
    """Build a canonical Permissions Policy header value from a spec."""
    features = _features_from_spec(spec)
    chunks: list[str] = []

    for raw_name in sorted(features, key=lambda item: str(item).lower()):
        feature = str(raw_name).strip()
        sources = _source_list(features[raw_name])
        if not sources:
            chunks.append(f"{feature}=()")
            continue
        rendered = " ".join(_format_source(source) for source in sources)
        chunks.append(f"{feature}=({rendered})")

    return ", ".join(chunks)


def validate_spec(spec: Any) -> list[str]:
    """Return a list of issues found in a permissions specification."""
    issues: list[str] = []
    features = _features_from_spec(spec)

    default = "deny"
    if isinstance(spec, Mapping) and "default" in spec:
        default = str(spec.get("default")).strip().lower()
    if default != "deny":
        issues.append("default_not_deny")

    for raw_name, raw_sources in features.items():
        feature = str(raw_name).strip().lower()
        if feature not in SUPPORTED_FEATURES:
            issues.append(f"unknown_feature:{feature}")
        sources = _source_list(raw_sources)
        if not sources:
            issues.append(f"empty_sources:{feature}")
        if any(source == "*" for source in sources):
            issues.append(f"wildcard_source:{feature}")

    return issues


def _response_header(response: Any, index: int) -> tuple[Any, str]:
    if isinstance(response, Mapping):
        header = response.get("header")
        if header is None:
            header = response.get("permissions_policy", "")
        return response.get("id", index), "" if header is None else str(header)
    return index, "" if response is None else str(response)


def header_batch(responses: Any, policy: Any) -> dict:
    """Validate a batch of response headers and report each response."""
    results: dict[Any, dict] = {}
    allowed = _policy_allowed(policy)

    for index, response in enumerate(responses or []):
        key, header = _response_header(response, index)
        parsed = parse_header(header)

        features = {
            name: tuple(sources) for name, sources in parsed["features"].items()
        }
        default_deny = check_default(parsed)
        frame_closed = check_frame_inherit(parsed, policy)
        sources_ok = all(
            check_sources(list(feature_sources), allowed)
            for feature_sources in features.values()
        )
        results[key] = {
            "features": features,
            "default_deny": default_deny,
            "frame_closed": frame_closed,
            "valid": default_deny and frame_closed and sources_ok,
        }

    return results