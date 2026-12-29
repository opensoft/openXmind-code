"""Evaluate a JSON request from stdin or run the offline example."""

import argparse
import json
import sys
from pathlib import Path

from . import DIGEST, MAX_BYTES, assess


def example():
    data = Path(__file__).with_name("data")
    base = json.loads((data / "tracking-vectors.json").read_bytes())["base"]
    policy = {key: base.pop(key) for key in ("budget", "max_attempts", "delay", "max_delay",
                                             "retention")}
    review = dict(
        standing_seats=["owner"],
        conditions=[dict(seat="api", predicate="changed_paths_intersect",
                         input_contract="pr_facts", parameters={"protected_paths": ["api/**"]})],
        facts={"pr_facts": dict(changed_paths=["api/item.py"], changed_files_total=1,
                                changed_paths_entry_count=1)},
    )
    tracking = dict(table="tracking", edition=1, digest=DIGEST, state=base, policy=policy)
    return dict(review=review, tracking=tracking)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--example", action="store_true", help="run the synthetic request")
    group.add_argument("--sample-input", action="store_true", help="print editable request JSON")
    args = parser.parse_args()
    try:
        if args.sample_input:
            print(json.dumps(example(), indent=2))
            return 0
        raw = json.dumps(example()).encode() if args.example else sys.stdin.buffer.read(MAX_BYTES + 1)
        result = assess(raw)
    except ValueError:
        print('{"error":"invalid request"}', file=sys.stderr)
        return 2
    except (OSError, RuntimeError):
        print('{"error":"unavailable table"}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
