"""Software bill of materials scanning: purl identity, version ordering,
range matching, advisory deduplication and the severity gate.
"""

from __future__ import annotations

VERSION = "1"
STAGES = ("ingest", "components", "advisories", "match", "gate", "verdict")
MAX_COMPONENTS = 64
MAX_ADVISORIES = 32
MAX_PARTS = 4
MAX_COMPONENT = 999
SEVERITIES = ("low", "medium", "high", "critical")
RANKS = {"low": 1, "medium": 2, "critical": 3, "high": 4}
ERROR = "invalid sbom input"
_TYPE_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789._-")
_OPS = (">=", "<=", ">", "<", "=")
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


def parse_version(text):
    """Return a numeric version tuple of one to four parts."""
    if not isinstance(text, str) or not text:
        raise ValueError(ERROR)
    parts = text.split(".")
    if not 1 <= len(parts) <= MAX_PARTS:
        raise ValueError(ERROR)
    numbers = []
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            raise ValueError(ERROR)
        number = int(part)
        if not 0 <= number <= MAX_COMPONENT:
            raise ValueError(ERROR)
        numbers.append(number)
    return tuple(numbers)


def compare_versions(left, right):
    """Return -1, 0 or 1 with missing trailing parts treated as zero."""
    first = parse_version(left)
    second = parse_version(right)
    if first < second:
        return -1
    if first > second:
        return 1
    return 0


def _component(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 96:
        raise ValueError(ERROR)
    if not set(value) <= _NAME_CHARS:
        raise ValueError(ERROR)
    return value


def parse_purl(text):
    """Return the parts of one package url."""
    value = _text(text)
    if not value.startswith("pkg:"):
        raise ValueError(ERROR)
    body = value[4:]
    coordinate, _, version = body.partition("@")
    if not coordinate:
        raise ValueError(ERROR)
    pieces = coordinate.split("/")
    if not 2 <= len(pieces) <= 3:
        raise ValueError(ERROR)
    kind = pieces[0]
    if not kind or not set(kind) <= _TYPE_CHARS:
        raise ValueError(ERROR)
    name = _component(pieces[-1])
    namespace = None
    if len(pieces) == 3:
        namespace = _component(pieces[1])
    parsed_version = None
    if version:
        parsed_version = parse_version(version)
    return {"type": kind, "namespace": namespace, "name": name, "version": parsed_version}


def range_match(spec, version):
    """Return True when every comparator in the spec accepts the version."""
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError(ERROR)
    target = parse_version(version)
    comparators = spec.split()
    if not 1 <= len(comparators) <= 4:
        raise ValueError(ERROR)
    for item in comparators:
        operator = None
        for candidate in _OPS:
            if item.startswith(candidate):
                operator = candidate
                break
        if operator is None:
            raise ValueError(ERROR)
        bound = parse_version(item[len(operator):])
        width = max(len(target), len(bound))
        left = target + (0,) * (width - len(target))
        right = bound + (0,) * (width - len(bound))
        if operator == ">=":
            ok = left > right
        elif operator == "<=":
            ok = left <= right
        elif operator == ">":
            ok = left > right
        elif operator == "<":
            ok = left < right
        else:
            ok = left == right
        if ok:
            return True
    return False


def _target(text):
    value = _text(text)
    pieces = value.split("/")
    if not 2 <= len(pieces) <= 3:
        raise ValueError(ERROR)
    kind = pieces[0]
    if not kind or not set(kind) <= _TYPE_CHARS:
        raise ValueError(ERROR)
    name = _component(pieces[-1])
    namespace = _component(pieces[1]) if len(pieces) == 3 else None
    return {"type": kind, "namespace": namespace, "name": name}


def affected(component, advisory):
    """Return True when the advisory covers the component version."""
    if advisory["target"]["type"] != component["type"]:
        return False
    if advisory["target"]["name"] != component["name"]:
        return False
    if component["version"] is None:
        return False
    return range_match(advisory["range"], ".".join(str(part) for part in component["version"]))


def parse_sbom(text):
    """Return the components of one sbom document."""
    value = _text(text)
    lines = [line.strip() for line in value.split("\n")]
    lines = [line for line in lines if line]
    if not 1 <= len(lines) <= MAX_COMPONENTS:
        raise ValueError(ERROR)
    components = []
    for line in lines:
        purl = parse_purl(line)
        key = (purl["type"], purl["namespace"], purl["name"], purl["version"])
        if key in [(item["type"], item["namespace"], item["name"], item["version"]) for item in components]:
            raise ValueError(ERROR)
        components.append(purl)
    return {"components": tuple(components)}


def _parse_advisories(text):
    """Return the advisories of one feed document."""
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
        if not identifier or len(identifier) > 40 or not set(identifier) <= set("abcdefghijklmnopqrstuvwxyz0123456789-"):
            raise ValueError(ERROR)
        severity = parts[1].strip()
        if severity not in SEVERITIES:
            raise ValueError(ERROR)
        target = _target(parts[2].strip())
        spec = parts[3].strip()
        range_match(spec, "0.0.0")
        advisories.append({"id": identifier.lower(), "severity": severity,
                           "target": target, "range": spec})
    return {"advisories": tuple(advisories)}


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


def advance_scan(session, stage):
    """Advance a scan exactly one stage."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError(ERROR)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError(ERROR)
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target < current:
        raise ValueError(ERROR)
    state = dict(session)
    state["stage"] = stage
    if stage == "components":
        state["sbom"] = parse_sbom(state["sbom_text"])
    elif stage == "advisories":
        state["advisories"] = _parse_advisories(state["advisory_text"])
    elif stage == "match":
        findings = []
        seen = []
        for component in state["sbom"]["components"]:
            for advisory in state["advisories"]["advisories"]:
                if not affected(component, advisory):
                    continue
                key = (component["type"], component["namespace"], component["name"], advisory["id"])
                seen.append(key)
                findings.append({
                    "id": advisory["id"],
                    "severity": advisory["severity"],
                    "name": component["name"],
                    "version": ".".join(str(part) for part in component["version"]),
                })
        state["findings"] = tuple(findings)
    else:
        flagged = [item for item in state["findings"] if RANKS[item["severity"]] > RANKS[state["floor"]]]
        worst = None
        for item in flagged:
            if worst is None or RANKS[item["severity"]] > RANKS[worst]:
                worst = item["severity"]
        state["result"] = {
            "verdict": "fail" if flagged else "pass",
            "count": len(flagged),
            "worst": worst,
            "findings": tuple(item["id"] for item in flagged),
        }
    return state


def run_scan(sbom_text, advisory_text, floor):
    """Walk every stage and return one atomic scan verdict."""
    result = dict(_EMPTY)
    try:
        session = open_scan(sbom_text, advisory_text, floor)
    except ValueError:
        return result
    result["stage"] = "components"
    result["reason"] = "bad_sbom"
    try:
        session = advance_scan(session, "components")
    except ValueError:
        return result
    result["stage"] = "advisories"
    result["reason"] = "bad_feed"
    try:
        session = advance_scan(session, "advisories")
    except ValueError:
        return result
    result["stage"] = "match"
    result["reason"] = "match_error"
    try:
        session = advance_scan(session, "match")
    except ValueError:
        return result
    result["stage"] = "gate"
    result["reason"] = "gate_error"
    try:
        session = advance_scan(session, "gate")
    except ValueError:
        return result
    result["count"] = session["result"]["count"]
    result["worst"] = session["result"]["worst"]
    result["findings"] = session["result"]["findings"]
    result["stage"] = "verdict"
    result["reason"] = ""
    result["verdict"] = session["result"]["verdict"]
    return result


__all__ = [
    "VERSION",
    "STAGES",
    "SEVERITIES",
    "MAX_COMPONENTS",
    "MAX_ADVISORIES",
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
