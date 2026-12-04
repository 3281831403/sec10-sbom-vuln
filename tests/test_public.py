"""Public contract tests for sbom vulnerability scanning."""

from __future__ import annotations

import pytest

from sbomscan import (
    advance_scan,
    affected,
    compare_versions,
    open_scan,
    parse_purl,
    parse_sbom,
    parse_version,
    range_match,
    run_scan,
)

SBOM = "\n".join([
    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
    "pkg:npm/lodash@4.17.20",
    "pkg:npm/lodash@4.17.21",
    "pkg:pypi/django@3.2.0",
])

FEED = "\n".join([
    "cve-2021-44228|critical|maven/org.apache.logging.log4j/log4j-core|>=2.0.0 <2.17.0",
    "cve-2021-23337|high|npm/lodash|>=4.0.0 <4.17.21",
    "cve-2022-0001|low|npm/lodash|<4.17.20",
    "cve-2021-33203|medium|pypi/django|>=2.2.0 <3.2.1",
])


def test_version_ordering_pads_missing_parts() -> None:
    assert parse_version("1.2.3") == (1, 2, 3)
    assert parse_version("2") == (2,)
    assert compare_versions("1.2", "1.2.0") == 0
    assert compare_versions("1.2.0", "1.10.0") == -1
    assert compare_versions("2.0", "1.9.9") == 1
    assert compare_versions("1.2.3", "1.2.3") == 0
    with pytest.raises(ValueError):
        parse_version("1..2")
    with pytest.raises(ValueError):
        parse_version("1.2.3.4.5")


def test_purl_shape_and_namespace() -> None:
    purl = parse_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
    assert purl == {"type": "maven", "namespace": "org.apache.logging.log4j",
                    "name": "log4j-core", "version": (2, 14, 1)}
    assert parse_purl("pkg:npm/lodash@4.17.21")["namespace"] is None
    assert parse_purl("pkg:npm/lodash")["version"] is None
    with pytest.raises(ValueError):
        parse_purl("npm/lodash@1.0.0")
    with pytest.raises(ValueError):
        parse_purl("pkg:NPM/lodash@1.0.0")
    with pytest.raises(ValueError):
        parse_purl("pkg:npm/@1.0.0")


def test_range_matching_is_conjunctive() -> None:
    assert range_match(">=2.0.0 <2.17.0", "2.14.1") is True
    assert range_match(">=2.0.0 <2.17.0", "2.17.0") is False
    assert range_match(">=2.0.0 <2.17.0", "1.9.9") is False
    assert range_match("<4.17.20", "4.17.20") is False
    assert range_match("=4.17.20", "4.17.20") is True
    assert range_match(">4.0", "4.0.0") is False
    with pytest.raises(ValueError):
        range_match(">>1.0", "1.0")
    with pytest.raises(ValueError):
        range_match("", "1.0")


def test_advisory_target_includes_namespace() -> None:
    component = parse_purl("pkg:maven/org.acme/lib@1.4.2")
    other = {"target": {"type": "maven", "namespace": "org.other", "name": "lib"},
             "range": ">=1.0.0"}
    assert affected(component, other) is False
    assert parse_sbom(SBOM)["components"][0]["name"] == "log4j-core"
    assert len(parse_sbom(SBOM)["components"]) == 4
    with pytest.raises(ValueError):
        parse_sbom(SBOM + "\npkg:npm/lodash@4.17.20")
    with pytest.raises(ValueError):
        parse_sbom("lodash@4.17.20")


def test_scan_walks_every_stage_and_applies_the_floor() -> None:
    assert run_scan(SBOM, FEED, "high") == {
        "verdict": "fail",
        "stage": "verdict",
        "reason": "",
        "count": 2,
        "worst": "critical",
        "findings": ("cve-2021-44228", "cve-2021-23337"),
    }
    assert run_scan(SBOM, FEED, "critical")["count"] == 1
    session = open_scan(SBOM, FEED, "high")
    with pytest.raises(ValueError):
        advance_scan(session, "advisories")
    assert session["stage"] == "ingest"
