"""Additional EvidenceReceipt v2 checks for a signed secret-egress decision.

These are structural rules from internal/egressevidence and
internal/contract/receipt. A signature does not prove that the producer
consulted the registry, persisted a record or covered a time interval.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ._common import _is_valid_rfc3339

KIND = "secret_egress_decision_v1"
_ID = re.compile(r"[a-zA-Z0-9._:-]{1,128}")
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")
_REQUIRED = frozenset(
    "version action_id decision_id site_id plane transport location view boundary phase "
    "destination_kind pattern_class rule_id finding_disposition planned_byte_form "
    "authorization persistence_policy".split()
)
_OPTIONAL = {"destination_ref", "destination_redaction", "outcome", "rewrite_fallback"}
_BOUNDARIES = {
    "upstream_request": (
        "fetch",
        "forward",
        "reverse",
        "intercept",
        "websocket",
        "mcp_http_listener",
        "mcp_http_upstream",
        "mcp_ws",
        "mcp_stdio",
    ),
    "tunnel_admission": ("connect",),
    "upstream_frame": ("websocket",),
    "tool_dispatch": ("mcp_http_listener", "mcp_http_upstream", "mcp_ws", "mcp_stdio"),
}
_ORIGIN = ("operator", "builtin")


def _identifier(value: Any) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _host(host: Any) -> bool:
    if not isinstance(host, str) or not 1 <= len(host) <= 253 or "%" in host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Numeric final labels also cover noncanonical legacy IPv4 spellings.
        labels = host.split(".")
        if re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]*)", labels[-1]):
            return False
        return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return False
    return host == str(ip)


def _destination(d: dict[str, Any]) -> bool:
    local = d["transport"] == "mcp_stdio"
    if d["destination_kind"] != ("local_process" if local else "network"):
        return False
    if "destination_redaction" in d:
        return "destination_ref" not in d and d["destination_redaction"] == {
            "reason": "classified_sensitive"
        }
    ref = d.get("destination_ref")
    return _identifier(ref) if local else _host(ref)


def _policy(d: dict[str, Any]) -> bool:
    disposition = d["finding_disposition"]
    form = d["planned_byte_form"]
    if form not in ("original", "none", "transformed"):
        return False
    if (disposition == "block" and form != "none") or (
        disposition == "redact" and form == "original"
    ):
        return False
    auth = d["authorization"]
    if disposition in ("authorize", "exempt"):
        expected = "authorization" if disposition == "authorize" else "exemption"
        if not (
            isinstance(auth, dict)
            and auth.keys() == {"kind", "ref", "origin"}
            and auth["kind"] == expected
            and _identifier(auth["ref"])
            and auth["origin"] in _ORIGIN
        ):
            return False
    elif disposition not in ("block", "redact", "observe") or auth != {"kind": "none"}:
        return False
    if "rewrite_fallback" in d:
        fallback = d["rewrite_fallback"]
        if not (
            isinstance(fallback, dict)
            and fallback.keys() == {"reason", "policy_origin", "policy_ref"}
            and fallback["policy_origin"] in _ORIGIN
            and _identifier(fallback["policy_ref"])
            and fallback["reason"]
            in (
                "opaque_arguments",
                "no_safe_raw_span",
                "unparseable_body",
                "unsupported_encoding",
                "unsupported_shape",
            )
        ):
            return False
    return d["persistence_policy"] in ("best_effort", "required_before_action")


def _observation(d: dict[str, Any]) -> bool:
    # Preserve evidence of a contradiction between planned and actual bytes.
    if d["phase"] == "intent":
        return "outcome" not in d
    outcome = d.get("outcome")
    if (
        d["phase"] != "outcome"
        or not isinstance(outcome, dict)
        or outcome.keys() != {"release", "byte_form"}
    ):
        return False
    if outcome["release"] == "none":
        return bool(outcome["byte_form"] == "none")
    return outcome["release"] in ("partial", "complete", "unknown") and outcome["byte_form"] in (
        "original",
        "transformed",
        "unknown",
    )


def check_decision(payload: dict[str, Any], event_id: str) -> str | None:
    if (
        payload.keys() != {"registry_hash", "decision"}
        or not isinstance(payload["registry_hash"], str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["registry_hash"])
    ):
        return "invalid secret-egress payload or registry hash"
    d = payload["decision"]
    if not isinstance(d, dict) or not _REQUIRED <= d.keys() <= _REQUIRED | _OPTIONAL:
        return "invalid secret-egress decision fields"
    if type(d["version"]) is not int or d["version"] != 1:
        return "unsupported secret-egress decision version"
    for field in ("action_id", "decision_id"):
        if not isinstance(d[field], str) or not _UUID.fullmatch(d[field]) or d[field] == event_id:
            return "invalid secret-egress identifier"
    if (
        d["action_id"] == d["decision_id"]
        or not _identifier(d["site_id"])
        or not _identifier(d["rule_id"])
    ):
        return "invalid secret-egress decision identity"
    if (
        d["plane"] != "proxy"
        or not isinstance(d["boundary"], str)
        or d["transport"] not in _BOUNDARIES.get(d["boundary"], ())
        or d["view"]
        not in ("normalized", "original", "post_transform", "authorization", "reassembled")
        or d["location"] not in ("url", "header", "body", "tool_arguments", "frame", "envelope")
        or d["pattern_class"] not in ("core_floor", "configured")
    ):
        return "invalid secret-egress classification"
    if not _destination(d) or not _policy(d) or not _observation(d):
        return "inconsistent secret-egress decision"
    return None


def canonical_time(value: Any) -> bool:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{0,8}[1-9])?Z",
        value,
    ):
        return False
    # Go accepts year zero. Substitute another leap year for calendar validation.
    calendar_value = "2000" + value[4:] if value.startswith("0000-") else value
    return value != "0001-01-01T00:00:00Z" and _is_valid_rfc3339(calendar_value)
