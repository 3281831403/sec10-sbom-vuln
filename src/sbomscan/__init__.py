"""Public interface, re-exported from the implementation module."""

from .scan import (
    VERSION,
    STAGES,
    SEVERITIES,
    MAX_COMPONENTS,
    MAX_ADVISORIES,
    parse_version,
    compare_versions,
    parse_purl,
    range_match,
    affected,
    parse_sbom,
    open_scan,
    advance_scan,
    run_scan,
)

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
    "open_scan",
    "advance_scan",
    "run_scan",
]
