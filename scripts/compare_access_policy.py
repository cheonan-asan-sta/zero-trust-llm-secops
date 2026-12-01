"""Compare local policy files and check a previously saved comparison report."""

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from app.services.policy_comparison import PolicyBaselineChanged, compare_policy
from app.services.zero_trust import POLICY_PATH
from app.zero_trust_models import (
    PolicyComparisonRequest,
    PolicyComparisonResult,
    ZeroTrustPolicyBundle,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current", type=Path, default=POLICY_PATH)
    parser.add_argument("--request", type=Path, required=True, help="JSON body of the comparison API")
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("--output", type=Path, help="Write a new comparison report")
    output.add_argument("--verify", type=Path, help="Compare with an existing report without writing")
    args = parser.parse_args(argv)

    try:
        current = ZeroTrustPolicyBundle.model_validate_json(args.current.read_bytes())
        if len({resource.resource_id for resource in current.resources}) != len(current.resources):
            print("Current policy contains duplicate resources.", file=sys.stderr)
            return 2
        request = PolicyComparisonRequest.model_validate_json(args.request.read_bytes())
        result = compare_policy(current, request)
        if args.verify:
            expected = PolicyComparisonResult.model_validate_json(args.verify.read_bytes())
            actual_fields = result.model_dump()
            expected_fields = expected.model_dump()
            different = [key for key, value in actual_fields.items() if value != expected_fields[key]]
            if different:
                print("Comparison differs in " + ", ".join(different), file=sys.stderr)
                return 1
            print(f"Verified comparison report for {result.compared} requests.")
        else:
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(result.model_dump_json(indent=2) + "\n")
            print(f"Saved comparison report for {result.compared} requests.")
    except ValidationError as error:
        print(f"Invalid policy, request or report ({error.error_count()} validation errors).", file=sys.stderr)
        return 2
    except OverflowError:
        print("Policy comparison time outside the supported range.", file=sys.stderr)
        return 2
    except (OSError, PolicyBaselineChanged) as error:
        print(error, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
