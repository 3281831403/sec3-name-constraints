"""Name-constraint parsing and enforcement.

A name and a constraint entry both use the form ``type:value``.  The
supported types are ``dns``, ``email`` and ``ip``.  A DNS value is a domain
name, an email value uses the domain part of the address, and an IP value is
an address or network in CIDR notation.

The public surface is parse_constraints, match_domain, in_permitted,
in_excluded, inherit, check_name, validate_constraints and name_batch.
"""

from __future__ import annotations

import ipaddress
from typing import Any


SUPPORTED_TYPES = frozenset({"dns", "email", "ip"})

ISSUE_EXCLUDED = "excluded"
ISSUE_NOT_PERMITTED = "not-permitted"
ISSUE_EMPTY_PERMITTED = "empty-permitted"
ISSUE_UNSUPPORTED_TYPE = "unsupported-type"
ISSUE_INVALID_CONSTRAINT = "invalid-constraint"
ISSUE_INVERTED = "inverted-constraint"
ISSUE_UNSUPPORTED_NAME = "unsupported-name-type"
ISSUE_INVALID_NAME = "invalid-name"
ISSUE_INVALID_CONSTRAINTS = "invalid-constraints"


def _entries(value: Any) -> list[Any]:
    """Return a constraint collection as a list without splitting strings."""
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        return [value]
    try:
        return list(value)
    except TypeError:
        return [value]


def _split_entry(raw: Any) -> tuple[str, str]:
    """Split a typed entry into a lower-case type and its value."""
    if not isinstance(raw, str):
        return "", ""
    entry_type, separator, value = raw.partition(":")
    if not separator:
        return "", ""
    return entry_type.strip().lower(), value.strip()


def _normalise_entry(raw: Any) -> str:
    """Canonicalise one entry for the parsed constraint dictionary."""
    text = str(raw).strip()
    entry_type, separator, value = text.partition(":")
    if not separator:
        return text
    return f"{entry_type.strip()}:{value.strip()}"


def _canonical_entry(raw: Any) -> str:
    """Canonicalise one entry for merging and inheritance."""
    text = str(raw).strip()
    entry_type, separator, value = text.partition(":")
    if not separator:
        return text.lower()
    return f"{entry_type.strip().lower()}:{value.strip().lower()}"


def _dedupe(entries: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for entry in entries:
        if entry not in seen:
            seen.add(entry)
            result.append(entry)
    return result


def parse_constraints(ext: dict) -> dict:
    """Parse a name-constraints extension into canonical entries.

    Both the permitted and the excluded collection are preserved.  Entries
    are returned in declaration order with their type and value separated by
    a colon.
    """
    if not isinstance(ext, dict):
        raise TypeError("name constraints must be a mapping")

    permitted = _entries(ext.get("permitted"))
    excluded = _entries(ext.get("excluded"))
    return {
        "permitted": [_normalise_entry(entry) for entry in permitted],
        "excluded": [_normalise_entry(entry) for entry in excluded],
    }


def match_domain(name: str, base: str) -> bool:
    """Return whether a domain name falls at or below a base domain."""
    if not isinstance(name, str) or not isinstance(base, str):
        return False

    candidate = name.strip().rstrip(".").lower()
    parent = base.strip().rstrip(".").lower()
    if not candidate or not parent:
        return False
    return candidate == parent or candidate.endswith("." + parent)


def _value_within(entry_type: str, child: str, parent: str) -> bool:
    """Return whether one typed value is contained in another."""
    left = child.strip().lower()
    right = parent.strip().lower()
    if not left or not right:
        return False

    if entry_type == "dns":
        return left == right or left.endswith("." + right)

    if entry_type == "email":
        left_domain = left.rsplit("@", 1)[-1]
        right_domain = right.rsplit("@", 1)[-1]
        return (
            bool(left_domain)
            and bool(right_domain)
            and (
                left_domain == right_domain
                or left_domain.endswith("." + right_domain)
            )
        )

    if entry_type == "ip":
        try:
            child_network = ipaddress.ip_network(left, strict=False)
            parent_network = ipaddress.ip_network(right, strict=False)
        except (ValueError, TypeError):
            return False
        try:
            return child_network.subnet_of(parent_network)
        except TypeError:
            return False

    return False


def _value_match(entry_type: str, name_value: str, constraint: str) -> bool:
    """Return whether a typed name is covered by a constraint value."""
    if entry_type == "dns":
        return match_domain(name_value, constraint)

    if entry_type == "email":
        if "@" not in name_value:
            return False
        domain = name_value.rsplit("@", 1)[1]
        base = constraint.rsplit("@", 1)[-1]
        return match_domain(domain, base)

    if entry_type == "ip":
        try:
            address = ipaddress.ip_address(name_value.strip())
            network = ipaddress.ip_network(constraint.strip(), strict=False)
        except ValueError:
            return False
        return address in network

    return False


def in_permitted(name: str, permitted: list[str]) -> bool:
    """Return whether a typed name is covered by the permitted collection."""
    name_type, name_value = _split_entry(name)
    if name_type not in SUPPORTED_TYPES or not name_value:
        return False

    if not permitted:
        return False

    for raw in _entries(permitted):
        entry_type, entry_value = _split_entry(raw)
        if entry_type != name_type or not entry_value:
            continue
        if _value_match(entry_type, name_value, entry_value):
            return True
    return False


def in_excluded(name: str, excluded: list[str]) -> bool:
    """Return whether a typed name is covered by the excluded collection."""
    name_type, name_value = _split_entry(name)
    if name_type not in SUPPORTED_TYPES or not name_value:
        return False

    if not excluded:
        return False

    for raw in _entries(excluded):
        entry_type, entry_value = _split_entry(raw)
        if entry_type != name_type or not entry_value:
            continue
        if _value_match(entry_type, name_value, entry_value):
            return True
    return False


def inherit(parent: dict, child: dict) -> dict:
    """Combine a parent constraint set with a child constraint set.

    The child's permitted set is the narrowed continuation of the chain.
    Excluded constraints accumulate at every level and can never be dropped
    by a subordinate: the returned excluded set is the de-duplicated union
    of the parent's and the child's exclusions (and, when chained repeatedly,
    of every level above).
    """
    parent_constraints = parent if isinstance(parent, dict) else {}
    child_constraints = child if isinstance(child, dict) else {}
    permitted = [
        _canonical_entry(entry)
        for entry in _entries(child_constraints.get("permitted"))
    ]
    parent_excluded = [
        _canonical_entry(entry)
        for entry in _entries(parent_constraints.get("excluded"))
    ]
    child_excluded = [
        _canonical_entry(entry)
        for entry in _entries(child_constraints.get("excluded"))
    ]
    excluded = _dedupe(parent_excluded + child_excluded)
    return {"permitted": permitted, "excluded": excluded}


def check_name(name: str, constraints: dict) -> list[str]:
    """Return the issue list for one typed name under a constraint set."""
    if not isinstance(name, str):
        return [ISSUE_INVALID_NAME]

    name_type, name_value = _split_entry(name)
    if name_type not in SUPPORTED_TYPES:
        return [ISSUE_UNSUPPORTED_NAME]
    if not name_value:
        return [ISSUE_INVALID_NAME]
    if not isinstance(constraints, dict):
        return [ISSUE_INVALID_CONSTRAINTS]

    permitted = _entries(constraints.get("permitted"))
    excluded = _entries(constraints.get("excluded"))

    # Exclusions are always evaluated first and win over permissions.
    if in_excluded(name, excluded):
        return [ISSUE_EXCLUDED]
    if in_permitted(name, permitted):
        return []
    if not permitted:
        return [ISSUE_EMPTY_PERMITTED]
    return [ISSUE_NOT_PERMITTED]


def validate_constraints(constraints: dict) -> list[str]:
    """Return structural and policy problems for a constraint set."""
    if not isinstance(constraints, dict):
        return [ISSUE_INVALID_CONSTRAINTS]

    permitted = _entries(constraints.get("permitted"))
    excluded = _entries(constraints.get("excluded"))
    issues: set[str] = set()

    for raw in permitted + excluded:
        entry_type, entry_value = _split_entry(raw)
        if entry_type not in SUPPORTED_TYPES:
            issues.add(ISSUE_UNSUPPORTED_TYPE)
            continue
        if not entry_value:
            issues.add(ISSUE_INVALID_CONSTRAINT)

    for raw in excluded:
        entry_type, entry_value = _split_entry(raw)
        if entry_type not in SUPPORTED_TYPES or not entry_value:
            continue
        for allowed in permitted:
            allowed_type, allowed_value = _split_entry(allowed)
            if allowed_type != entry_type or not allowed_value:
                continue
            if _value_within(entry_type, allowed_value, entry_value):
                issues.add(ISSUE_INVERTED)

    return sorted(issues)


def name_batch(links: list[dict]) -> dict:
    """Validate multiple name links and return one result per link."""
    if not isinstance(links, (list, tuple)):
        raise TypeError("links must be a sequence of mappings")

    results: list[dict] = []

    for link in links:
        if not isinstance(link, dict):
            raise TypeError("each link must be a mapping")

        name = link.get("name", "")
        constraints = link.get("constraints") or {}
        issues = check_name(name, constraints)
        results.append(
            {
                "name": name,
                "issues": issues,
                "accepted": not issues,
            }
        )

    return {"results": results}