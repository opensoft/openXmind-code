# openXmind

Plan a review and decide the next step for an existing intent. This
offline package uses deterministic rules and the Python standard library.
It needs no factory checkout, model, network service or credentials.

## Install and run

From this code leg in a fresh Python 3.12 virtual environment, run

```sh
python -m pip install --only-binary=:all: --require-hashes -r requirements.txt
python -m pip install --no-index --no-deps --no-build-isolation .
python -m pip check
openxmind --example
openxmind --sample-input | openxmind
tests="$PWD/tests"
(cd /tmp && python -I -B -m unittest discover -s "$tests")
```

The example selects owner and api, then recommends polling the original
handle after two seconds. Each computation reports zero effects.

## Host interface

`openxmind --sample-input` prints a complete editable JSON request.
Supply either section or both on stdin. The CLI and `assess(raw_bytes)`
accept one object up to 1 MiB and refuse duplicate fields or malformed
input without returning partial advice. The CLI exits 2 for rejected
input and 1 for an unavailable tracking table.

```python
from openxmind import plan

review = {
    "standing_seats": ["owner"],
    "conditions": [{
        "seat": "api", "predicate": "changed_paths_intersect",
        "input_contract": "pr_facts", "parameters": {"protected_paths": ["api/**"]},
    }],
    "facts": {"pr_facts": {
        "changed_paths": ["api/item.py"],
        "changed_files_total": 1, "changed_paths_entry_count": 1,
    }},
}
assert plan(review)["required_seats"] == ["owner", "api"]
```

- `plan(review)` takes a selected council's ordered standing seats,
  conditions and facts. The second predicate, `rule_touches_security_posture`,
  uses `security_surfaces` and `rule_facts.rule_touched_paths`. Use
  sorted unique relative paths and exact or trailing `/**` patterns.
  Both paths of a rename count as one entry. The result lists held and
  unmet conditions in input order. Conditions cannot supply a held flag.
- `decide(tracking)` requires table `tracking`, edition 1, the exported
  `DIGEST`, state and policy. It returns a decision, reason, delay and
  ordered trace of tested nodes. A refusal such as changed intent is a
  valid decision. Invalid input raises ValueError.

The host must authenticate the observations, select current rules and
perform all governance and freshness checks. Advice cannot commission
a council, approve an intent or initiate a retry. The package makes no
worker calls or durable writes. See provenance.json for source details.
