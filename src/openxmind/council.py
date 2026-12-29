"""Offline predicate and roster subset, with normalized path checks."""

from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass
from typing import Any, Mapping


class Refused(ValueError):
    """A refusal under the family's closed vocabulary.

    `code` is a `refusal_code` member; `member` names where it was found. The
    message carries those two and never the refused value.
    """

    def __init__(self, code: str, member: str | None = None):
        self.code = code
        self.member = member
        super().__init__(code if member is None else f"{code} at {member}")


PR_FACTS = "pr_facts"
RULE_FACTS = "rule_facts"

#: Every fact of each input contract, in the registry's order.
INPUT_CONTRACTS: Mapping[str, tuple[str, ...]] = {
    PR_FACTS: ("changed_paths", "changed_files_total", "changed_paths_entry_count"),
    RULE_FACTS: ("rule_touched_paths",),
}

#: A path list holds at most 6000 paths: the 3000-entry listing bound, which a
#: rename (one entry, two paths) can double.
MAX_PATHS = 6000
#: The producer's listing bound. A declared total above it is a listing the
#: gather cannot complete, so the fact set is unevaluable rather than read short.
MAX_LISTING_ENTRIES = 3000
MIN_PATTERNS = 1
MAX_PATTERNS = 256
TREE_SUFFIX = "/**"
_WILDCARDS = ("*", "?", "[")

_PATH_LISTS = frozenset({"changed_paths", "rule_touched_paths"})
_COUNTS = frozenset({"changed_files_total", "changed_paths_entry_count"})


@dataclass(frozen=True)
class PredicateSpec:
    predicate: str
    input_contract: str
    parameter: str
    reads: tuple[str, ...]
    path_fact: str


PREDICATES: Mapping[str, PredicateSpec] = {
    "changed_paths_intersect": PredicateSpec(
        predicate="changed_paths_intersect",
        input_contract=PR_FACTS,
        parameter="protected_paths",
        reads=INPUT_CONTRACTS[PR_FACTS],
        path_fact="changed_paths",
    ),
    "rule_touches_security_posture": PredicateSpec(
        predicate="rule_touches_security_posture",
        input_contract=RULE_FACTS,
        parameter="security_surfaces",
        reads=INPUT_CONTRACTS[RULE_FACTS],
        path_fact="rule_touched_paths",
    ),
}

def valid_path(path):
    if not isinstance(path, str) or not 1 <= len(path) <= 4096:
        return False
    if any(ord(char) < 32 or ord(char) == 127 for char in path):
        return False
    try:
        length = len(path.encode("utf-8"))
    except UnicodeEncodeError:
        return False
    return length <= 4096 and all(part not in {"", ".", ".."} for part in path.split("/"))


def pattern_is_valid(pattern: Any) -> bool:
    """An exact `relative_path`, or a `relative_path` followed by `/**`, with no
    `*`, `?` or `[` anywhere else (R5)."""
    if not isinstance(pattern, str):
        return False
    base = pattern[:-len(TREE_SUFFIX)] if pattern.endswith(TREE_SUFFIX) else pattern
    if any(mark in base for mark in _WILDCARDS):
        return False
    return valid_path(base)


def _any_match(paths, patterns, parameter):
    """Query the sorted facts without visiting every path per pattern."""
    held = False
    for pattern in patterns:
        tree = pattern.endswith(TREE_SUFFIX)
        root = pattern[:-len(TREE_SUFFIX)] if tree else pattern
        inside = root + "/"
        i = bisect_left(paths, inside)
        descendant = i < len(paths) and paths[i].startswith(inside)
        if tree:
            held |= descendant
        elif descendant:
            # A later malformed pattern must still override an earlier match.
            raise Refused("predicate_parameters_malformed", parameter)
        else:
            j = bisect_left(paths, root)
            held |= j < len(paths) and paths[j] == root
    return held


def check_condition(predicate: Any, input_contract: Any, parameters: Any) -> None:
    """Check one condition before reading any facts."""
    if not isinstance(predicate, str) or predicate not in PREDICATES:
        raise Refused("predicate_unknown", "predicate")
    spec = PREDICATES[predicate]
    if not isinstance(input_contract, str) or input_contract != spec.input_contract:
        raise Refused("predicate_parameters_malformed", "input_contract")
    if not isinstance(parameters, Mapping) or set(parameters) != {spec.parameter}:
        raise Refused("predicate_parameters_malformed", "parameters")
    patterns = parameters[spec.parameter]
    if not isinstance(patterns, list) or not MIN_PATTERNS <= len(patterns) <= MAX_PATTERNS:
        raise Refused("predicate_parameters_malformed", spec.parameter)
    for pattern in patterns:
        if not pattern_is_valid(pattern):
            raise Refused("predicate_parameters_malformed", spec.parameter)


def _fact_is_well_typed(fact: str, value: Any) -> bool:
    if fact in _PATH_LISTS:
        return (isinstance(value, list) and len(value) <= MAX_PATHS
                and all(isinstance(path, str) for path in value))
    if fact in _COUNTS:
        return (isinstance(value, int) and not isinstance(value, bool)
                and 0 <= value)
    return False


def evaluate(predicate: str, parameters: Mapping[str, Any], facts: Any) -> bool:
    """E2 step 10's evaluation of one condition over the AUTHORITATIVE facts.

    The condition has already passed `check_condition`. Paths are sorted. Order: evaluability (a
    read fact absent or outside the contract, then completeness: the entry count
    equals a total of at most 3000, and the path list holds one to two paths per
    entry), then the bare-directory evidence rule, then the decision.
    """
    spec = PREDICATES[predicate]
    if not isinstance(facts, Mapping):
        raise Refused("condition_unevaluable", spec.input_contract)
    for fact in spec.reads:
        if fact not in facts or not _fact_is_well_typed(fact, facts[fact]):
            raise Refused("condition_unevaluable", fact)
    if spec.input_contract == PR_FACTS:
        total = facts["changed_files_total"]
        count = facts["changed_paths_entry_count"]
        if count != total or total > MAX_LISTING_ENTRIES:
            raise Refused("condition_unevaluable", "changed_files_total")
        # Pre-review L5 (2026-10-09): every entry contributes one path, or two for
        # a rename, so a complete listing of n entries carries n to 2n paths.
        if not count <= len(facts["changed_paths"]) <= 2 * count:
            raise Refused("condition_unevaluable", "changed_paths")
    return _any_match(facts[spec.path_fact], parameters[spec.parameter], spec.parameter)


def expected_roster(standing_seats, conditions) -> list:
    """R6: the standing seats in order, then each held condition's seat in
    condition order, each appended only if absent."""
    roster = list(standing_seats)
    for condition in conditions:
        seat = condition["seat"]
        if condition["held"] and seat is not None and seat not in roster:
            roster.append(seat)
    return roster


def roster_rules(record) -> None:
    """Step 11's offline half and step 12: `condition_seat_unbound`, then the
    roster the record's own standing seats and held conditions fix. No oracle is
    read.

    The snapshot half runs them too, over the record a snapshot embeds (E4 step
    2; Phase 3 pre-review M3, 2026-10-09)."""
    prov = record["required_seats_provenance"]
    conditions = prov["conditions"]
    for condition in conditions:
        if condition["held"] and condition["seat"] is None:
            raise Refused("condition_seat_unbound", "seat")
    seats = record["required_seats"]
    if not seats:
        raise Refused("roster_empty", "required_seats")
    if len(set(seats)) != len(seats):
        raise Refused("roster_duplicate_seat", "required_seats")
    if seats != expected_roster(prov["standing_seats"], conditions):
        raise Refused("roster_mismatch", "required_seats")
