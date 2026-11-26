"""Public interface for name-constraint checks."""

from .check import (
    check_name,
    in_excluded,
    in_permitted,
    inherit,
    match_domain,
    name_batch,
    parse_constraints,
    validate_constraints,
)

__all__ = [
    "parse_constraints",
    "match_domain",
    "in_permitted",
    "in_excluded",
    "inherit",
    "check_name",
    "validate_constraints",
    "name_batch",
]