"""Explain review needs for a host-selected council and trustworthy observations."""

import re

from . import council
from .council import Refused


def _require(ok, member):
    if not ok:
        raise Refused("convening_malformed", member)


def _seat(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,255}", value)


def _check_rules(standing, rules):
    _require(type(standing) is list and len(standing) <= 64 and all(map(_seat, standing)),
             "standing_seats")
    _require(type(rules) is list and len(rules) <= 64, "conditions")
    contracts = set()
    for rule in rules:
        _require(type(rule) is dict and rule.keys() == {
            "seat", "predicate", "input_contract", "parameters"
        }, "condition")
        _require(rule["seat"] is None or _seat(rule["seat"]), "seat")
        council.check_condition(rule["predicate"], rule["input_contract"], rule["parameters"])
        contracts.add(rule["input_contract"])
    return contracts


def _check_facts(facts, contracts):
    if type(facts) is not dict or facts.keys() != contracts:
        raise Refused("fact_source_mismatch", "facts")
    for key, observation in facts.items():
        fields = council.INPUT_CONTRACTS[key]
        if type(observation) is not dict or observation.keys() != set(fields):
            raise Refused("condition_unevaluable", key)
        paths = observation[fields[0]]
        _require(type(paths) is list and len(paths) <= council.MAX_PATHS
                 and all(map(council.valid_path, paths)), fields[0])
        _require(paths == sorted(set(paths)), fields[0])


def plan(request):
    """Derive held flags and seat order. Never accept a precomputed result."""
    _require(type(request) is dict and request.keys() == {
        "standing_seats", "conditions", "facts"
    }, "review")
    standing = request["standing_seats"]
    rules = request["conditions"]
    facts = request["facts"]
    _check_facts(facts, _check_rules(standing, rules))
    conditions = []
    for rule in rules:
        predicate = rule["predicate"]
        contract = rule["input_contract"]
        held = council.evaluate(predicate, rule["parameters"], facts[contract])
        conditions.append(dict(seat=rule["seat"], predicate=predicate,
                               input_contract=contract, held=held))
    seats = council.expected_roster(standing, conditions)
    _require(len(seats) <= 64, "required_seats")
    council.roster_rules(dict(required_seats=seats, required_seats_provenance={
        "standing_seats": standing, "conditions": conditions,
    }))
    return dict(required_seats=seats, conditions=conditions, effects=0)
