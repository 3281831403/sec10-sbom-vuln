"""Software bill of materials scanning: purl identity, version ordering,
range matching, advisory deduplication and the severity gate.

The scan is a six-stage state machine (ingest -> components -> advisories
-> match -> gate -> verdict).  ``advance_scan`` moves exactly one stage at a
time; skipping, rewinding or replaying a stage is a ``ValueError``.
"""

from __future__ import annotations

VERSION = "1"
STAGES = ("ingest", "components", "advisories", "match", "gate", "verdict")
MAX_COMPONENTS = 64
MAX_ADVISORIES = 32
MAX_PARTS = 4
MAX_SEGMENT_DIGITS = 3
MAX_SEGMENT_VALUE = 999
MAX_NAME_LENGTH = 96
MAX_ID_LENGTH = 40
SEVERITIES = ("low", "medium", "high", "critical")
# Order follows the specification: 低 < 中 < 高 < 严重.
RANKS = {"low": 1, "medium": 2, "high": 3, "critical": 4}
ERROR = "invalid sbom input"

_PREFIX = "pkg:"
# Type tokens: lowercase letters, digits and the small purl symbol set.
_TYPE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789+.-")
# Coordinate segments (namespace and name): lowercase letters, digits and
# the small name symbol set.
_SEGMENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._-")
_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
# Longest operators first so that ">=" is never mistaken for ">".
_OPERATORS = (">=", "<=", ">", "<", "=")

_EMPTY = {
    "verdict": "none",
    "stage": "ingest",
    "reason": "malformed",
    "count": 0,
    "worst": None,
    "findings": (),
}


def _text(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return value


def _ascii_digits(part):
    return bool(part) and all("0" <= ch <= "9" for ch in part)


def parse_version(text):
    """Return a numeric version tuple of one to four parts.

    Every part is pure ASCII digits, at most three digits and at most 999.
    A part may carry a leading zero only when it is the single digit ``0``.
    """
    if not isinstance(text, str) or not text:
        raise ValueError(ERROR)
    parts = text.split(".")
    if not 1 <= len(parts) <= MAX_PARTS:
        raise ValueError(ERROR)
    numbers = []
    for part in parts:
        if not _ascii_digits(part):
            raise ValueError(ERROR)
        if len(part) > MAX_SEGMENT_DIGITS:
            raise ValueError(ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(ERROR)
        number = int(part)
        if number > MAX_SEGMENT_VALUE:
            raise ValueError(ERROR)
        numbers.append(number)
    return tuple(numbers)


def _padded(left, right):
    """Pad two version tuples on the right with zeros to equal width."""
    width = max(len(left), len(right))
    return (
        left + (0,) * (width - len(left)),
        right + (0,) * (width - len(right)),
    )


def compare_versions(left, right):
    """Return -1, 0 or 1 with missing trailing parts treated as zero.

    Therefore ``"1"`` and ``"1.0.0"`` compare equal.
    """
    first = parse_version(left)
    second = parse_version(right)
    first, second = _padded(first, second)
    if first < second:
        return -1
    if first > second:
        return 1
    return 0


def _segment(value):
    """Validate one coordinate segment (namespace or package name)."""
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_NAME_LENGTH:
        raise ValueError(ERROR)
    if any(ch not in _SEGMENT_CHARS for ch in value):
        raise ValueError(ERROR)
    return value


def parse_purl(text):
    """Return the parts of one package url.

    Shape: ``pkg:<type>[/<namespace>]/<name>[@<version>]``.  The fixed
    ``pkg:`` prefix is mandatory and the type and every coordinate segment
    use the restricted lowercase grammar.
    """
    value = _text(text)
    if not value.startswith(_PREFIX):
        raise ValueError(ERROR)
    body = value[len(_PREFIX):]
    coordinate, _, version = body.partition("@")
    if not coordinate:
        raise ValueError(ERROR)
    pieces = coordinate.split("/")
    if not 2 <= len(pieces) <= 3:
        raise ValueError(ERROR)
    kind = pieces[0]
    if not kind or any(ch not in _TYPE_CHARS for ch in kind):
        raise ValueError(ERROR)
    name = _segment(pieces[-1])
    namespace = None
    if len(pieces) == 3:
        namespace = _segment(pieces[1])
    parsed_version = None
    if version:
        parsed_version = parse_version(version)
    return {
        "type": kind,
        "namespace": namespace,
        "name": name,
        "version": parsed_version,
    }


def _parse_range_spec(spec):
    """Parse a range spec into ``(operator, padded-bound-tuple)`` pairs."""
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError(ERROR)
    tokens = spec.split()
    if not 1 <= len(tokens) <= 4:
        raise ValueError(ERROR)
    comparators = []
    for token in tokens:
        operator = None
        for candidate in _OPERATORS:
            if token.startswith(candidate):
                operator = candidate
                break
        if operator is None:
            raise ValueError(ERROR)
        bound = parse_version(token[len(operator):])
        comparators.append((operator, bound))
    return comparators


def range_match(spec, version):
    """Return True when EVERY comparator in the spec accepts the version.

    Comparators are space separated (one to four of them) and the five
    supported operators are ``>=``, ``<=``, ``>``, ``<`` and ``=``.
    Version tuples are right-zero-padded before comparison.
    """
    target = parse_version(version)
    for operator, bound in _parse_range_spec(spec):
        left, right = _padded(target, bound)
        if operator == ">=":
            ok = left >= right
        elif operator == "<=":
            ok = left <= right
        elif operator == ">":
            ok = left > right
        elif operator == "<":
            ok = left < right
        else:  # "="
            ok = left == right
        if not ok:
            return False
    return True


def _target(text):
    """Parse an advisory target coordinate with the purl split rules."""
    value = _text(text)
    pieces = value.split("/")
    if not 2 <= len(pieces) <= 3:
        raise ValueError(ERROR)
    kind = pieces[0]
    if not kind or any(ch not in _TYPE_CHARS for ch in kind):
        raise ValueError(ERROR)
    name = _segment(pieces[-1])
    namespace = _segment(pieces[1]) if len(pieces) == 3 else None
    return {"type": kind, "namespace": namespace, "name": name}


def affected(component, advisory):
    """Return True when the advisory covers the component.

    Type, middle namespace and name must all coincide.  A component without
    a namespace can only match an advisory without a namespace, and a
    component without a version is never affected.
    """
    target = advisory["target"]
    if target.get("type") != component.get("type"):
        return False
    if target.get("name") != component.get("name"):
        return False
    if target.get("namespace") != component.get("namespace"):
        return False
    version = component.get("version")
    if version is None:
        return False
    version_text = ".".join(str(part) for part in version)
    return range_match(advisory["range"], version_text)


def parse_sbom(text):
    """Return the components of one sbom document.

    At most ``MAX_COMPONENTS`` non-empty lines.  Two lines carrying the
    exact same package address are duplicates and are rejected.
    """
    value = _text(text)
    lines = [line.strip() for line in value.split("\n")]
    lines = [line for line in lines if line]
    if not 1 <= len(lines) <= MAX_COMPONENTS:
        raise ValueError(ERROR)
    components = []
    seen = set()
    for line in lines:
        purl = parse_purl(line)
        key = (
            purl["type"],
            purl["namespace"],
            purl["name"],
            purl["version"],
        )
        if key in seen:
            raise ValueError(ERROR)
        seen.add(key)
        components.append(purl)
    return {"components": tuple(components)}


def parse_advisories(text):
    """Return the advisories of one feed document.

    Every line has four ``|``-separated fields: id, severity, target
    coordinate and range.  At most ``MAX_ADVISORIES`` lines.  Duplicate
    announcements are collapsed at match time by the
    ``(type, namespace, name, id)`` identity.
    """
    value = _text(text)
    lines = [line.strip() for line in value.split("\n")]
    lines = [line for line in lines if line]
    if not 1 <= len(lines) <= MAX_ADVISORIES:
        raise ValueError(ERROR)
    advisories = []
    for line in lines:
        parts = line.split("|")
        if len(parts) != 4:
            raise ValueError(ERROR)
        identifier = parts[0].strip()
        if (
            not identifier
            or len(identifier) > MAX_ID_LENGTH
            or any(ch not in _ID_CHARS for ch in identifier)
        ):
            raise ValueError(ERROR)
        severity = parts[1].strip()
        if severity not in SEVERITIES:
            raise ValueError(ERROR)
        target = _target(parts[2].strip())
        spec = parts[3].strip()
        # Validate the whole range grammar up front.
        range_match(spec, "0.0.0")
        advisories.append({
            "id": identifier.lower(),
            "severity": severity,
            "target": target,
            "range": spec,
        })
    return {"advisories": tuple(advisories)}


# Backwards-compatible private name.
_parse_advisories = parse_advisories


def open_scan(sbom_text, advisory_text, floor):
    """Open a scan in the ingest stage."""
    if floor not in SEVERITIES:
        raise ValueError(ERROR)
    return {
        "stage": "ingest",
        "sbom_text": _text(sbom_text),
        "advisory_text": _text(advisory_text),
        "floor": floor,
        "sbom": None,
        "advisories": None,
        "findings": None,
        "result": None,
    }


def _match_findings(components, advisories):
    """Cross every component with every advisory and keep unique hits.

    A finding identity is the component coordinate triple plus the advisory
    id; the same identity reached through duplicate feed rows (or repeated
    encounters) is counted exactly once, in first-encounter order.
    """
    findings = []
    seen = set()
    for component in components:
        for advisory in advisories:
            if not affected(component, advisory):
                continue
            key = (
                component["type"],
                component["namespace"],
                component["name"],
                advisory["id"],
            )
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "id": advisory["id"],
                "severity": advisory["severity"],
                "name": component["name"],
                "version": ".".join(str(part) for part in component["version"]),
            })
    return tuple(findings)


def _apply_gate(findings, floor):
    """Apply the severity floor (inclusive) and summarize the hits.

    The floor tier itself is included.  ``worst`` is the highest tier among
    the gated hits; with no hits the count is zero and ``worst`` is None.
    The pass/fail conclusion is published later by the verdict stage.
    """
    floor_rank = RANKS[floor]
    flagged = [
        item for item in findings
        if RANKS[item["severity"]] >= floor_rank
    ]
    worst = None
    for item in flagged:
        if worst is None or RANKS[item["severity"]] > RANKS[worst]:
            worst = item["severity"]
    return {
        "count": len(flagged),
        "worst": worst,
        "findings": tuple(item["id"] for item in flagged),
    }


def advance_scan(session, stage):
    """Advance a scan exactly one stage and return the new session.

    The input session is never mutated.  Requesting any stage other than the
    immediate next one (a jump, a replay of the current stage or a rollback)
    raises ``ValueError``.  A failure while producing the stage artifact
    likewise raises and leaves the caller's session untouched.
    """
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError(ERROR)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError(ERROR)
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError(ERROR)

    state = dict(session)
    if stage == "components":
        state["sbom"] = parse_sbom(state["sbom_text"])
    elif stage == "advisories":
        state["advisories"] = parse_advisories(state["advisory_text"])
    elif stage == "match":
        state["findings"] = _match_findings(
            state["sbom"]["components"],
            state["advisories"]["advisories"],
        )
    elif stage == "gate":
        state["result"] = _apply_gate(state["findings"], state["floor"])
    elif stage == "verdict":
        summary = dict(state.get("result") or {})
        summary["verdict"] = "fail" if summary.get("count", 0) > 0 else "pass"
        state["result"] = summary
    state["stage"] = stage
    return state


def run_scan(sbom_text, advisory_text, floor):
    """Walk every stage and return one atomic scan report.

    The returned mapping has the fixed report shape
    ``verdict/stage/reason/count/worst/findings``.  Any stage failure yields
    the error report for that stage while retaining the count, worst tier
    and id list already settled by earlier stages.  Repeated calls with
    the same inputs return field-identical results.
    """
    report = dict(_EMPTY)
    try:
        session = open_scan(sbom_text, advisory_text, floor)
    except ValueError:
        return report

    walk = (
        ("components", "bad_sbom"),
        ("advisories", "bad_feed"),
        ("match", "match_error"),
        ("gate", "gate_error"),
        ("verdict", "verdict_error"),
    )
    for stage, reason in walk:
        report["stage"] = stage
        report["reason"] = reason
        try:
            session = advance_scan(session, stage)
        except ValueError:
            settled = session.get("result")
            if settled:
                report["count"] = settled.get("count", 0)
                report["worst"] = settled.get("worst")
                report["findings"] = settled.get("findings", ())
            return report

    result = session["result"]
    report["verdict"] = result["verdict"]
    report["stage"] = "verdict"
    report["reason"] = ""
    report["count"] = result["count"]
    report["worst"] = result["worst"]
    report["findings"] = result["findings"]
    return report


__all__ = [
    "VERSION",
    "STAGES",
    "MAX_COMPONENTS",
    "MAX_ADVISORIES",
    "MAX_PARTS",
    "SEVERITIES",
    "RANKS",
    "parse_version",
    "compare_versions",
    "parse_purl",
    "range_match",
    "affected",
    "parse_sbom",
    "parse_advisories",
    "open_scan",
    "advance_scan",
    "run_scan",
]
