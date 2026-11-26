"""Public tests for the name-constraint engine."""

from engine.namec import (
    check_name,
    inherit,
    match_domain,
    name_batch,
    parse_constraints,
)


def test_parse_constraints_keeps_every_entry():
    parsed = parse_constraints(
        {
            "permitted": ["dns:example.com", "dns:other.example"],
            "excluded": ["dns:blocked.example.com"],
        }
    )
    assert parsed["permitted"] == ["dns:example.com", "dns:other.example"]
    assert parsed["excluded"] == ["dns:blocked.example.com"]


def test_domain_matching_stops_at_a_label_boundary():
    assert match_domain("example.com", "example.com") is True
    assert match_domain("www.example.com", "example.com") is True
    assert match_domain("evil-example.com", "example.com") is False
    assert match_domain("notexample.com", "example.com") is False


def test_exclusion_wins_over_permission():
    constraints = {
        "permitted": ["dns:example.com"],
        "excluded": ["dns:blocked.example.com"],
    }
    assert check_name("dns:blocked.example.com", constraints) == ["excluded"]


def test_child_inherits_parent_constraints():
    parent = {
        "permitted": ["dns:example.com"],
        "excluded": ["dns:bad.example.com"],
    }
    child = {
        "permitted": ["dns:sub.example.com"],
        "excluded": ["dns:child-bad.example.com"],
    }
    merged = inherit(parent, child)
    assert merged["permitted"] == ["dns:sub.example.com"]
    assert set(merged["excluded"]) == {
        "dns:bad.example.com",
        "dns:child-bad.example.com",
    }


def test_batch_links_keep_their_own_constraints():
    links = [
        {
            "name": "dns:www.alpha.example",
            "constraints": {"permitted": ["dns:alpha.example"], "excluded": []},
        },
        {
            "name": "dns:www.beta.example",
            "constraints": {"permitted": ["dns:beta.example"], "excluded": []},
        },
    ]
    result = name_batch(links)
    assert [entry["accepted"] for entry in result["results"]] == [True, True]
    assert result["results"][1]["issues"] == []