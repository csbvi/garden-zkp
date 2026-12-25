"""Compare built contract classes and transaction sizes with network limits. Offline."""
import argparse
import json
import sys
from pathlib import Path

# Sepolia on Starknet 0.14.4, read 23 December 2026. Sequencer branch main-v0.14.4 at
# 1e9fb7a3c3aca31105a997a0f41e9928db913bc8. Recheck before every deployment.
#   crates/apollo_deployments/resources/app_configs/gateway_config.json
#   crates/apollo_deployments/resources/app_configs/sierra_compiler_config.json
#   crates/apollo_deployments/resources/app_configs/class_manager_config.json
#   crates/blockifier/resources/blockifier_versioned_constants_0_14_4.json
LIMITS = {
    "sierra_felts": 81920,
    "casm_felts": 81920,
    "class_bytes": 4089446,
    "casm_bytes": 4089446,
    "calldata_felts": 5000,
    "l2_gas": 1110000000,
    "sierra_version": ["1.10", "1.10"],
}
TIGHT = 0.70


def grade(value, limit):
    """A value equal to the limit is accepted by the network. Over 70% used is tight."""
    if value > limit:
        return "fail"
    return "tight" if value > TIGHT * limit else "pass"


def size(limits, subject, key, value):
    limit = limits[key]
    return subject, key, value, limit, f"{100*value/limit:.1f}%", grade(value, limit)


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def measure(path, limits):
    """The gateway measures the four submitted fields, without compiler debug data."""
    built = json.loads(path.read_bytes())
    program = built["sierra_program"]
    abi = built["abi"]
    submitted = {
        "sierra_program": program,
        "contract_class_version": built["contract_class_version"],
        "entry_points_by_type": built["entry_points_by_type"],
        "abi": abi if isinstance(abi, str) else json.dumps(abi),
    }
    name = path.name.removesuffix(".json").removesuffix(".contract_class")
    if name.endswith(".sierra"):  # As operator/daily/build.py names them, one folder per circuit.
        name = f"{path.parent.name}/{name.removesuffix('.sierra')}"
    major, minor, patch = (int(word, 16) for word in program[:3])
    low, high = (tuple(map(int, bound.split("."))) for bound in limits["sierra_version"])
    # The gateway ignores the patch number at the upper bound.
    supported = low <= (major, minor) <= high
    rows = [
        size(limits, name, "sierra_felts", len(program)),
        size(limits, name, "class_bytes", len(compact(submitted))),
        (name, "sierra_version", f"{major}.{minor}.{patch}", "-".join(limits["sierra_version"]),
         "n/a", "pass" if supported else "fail"),
    ]
    compiled = path.with_name(path.name.replace(".contract_class.", ".compiled_contract_class.")
                              .replace(".sierra.", ".casm."))
    if compiled != path and compiled.is_file():
        casm = json.loads(compiled.read_bytes())
        rows.append(size(limits, name, "casm_felts", len(casm["bytecode"])))
        rows.append(size(limits, name, "casm_bytes", len(compact(casm))))
    else:
        rows.append((name, "casm_felts", "n/a", limits["casm_felts"], "n/a", "not measured"))
    return rows


def named(text):
    name, separator, value = text.partition("=")
    if not (name and separator and value.isdecimal()):
        raise argparse.ArgumentTypeError("expected NAME=NUMBER")
    return name, int(value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("classes", nargs="*", type=Path, help="built *.contract_class.json or *.sierra.json files")
    parser.add_argument("--limits", type=Path, help="JSON object overriding the built-in limits")
    parser.add_argument("--calldata", action="append", default=[], type=named, metavar="NAME=FELTS")
    parser.add_argument("--l2-gas", action="append", default=[], type=named, metavar="NAME=GAS")
    args = parser.parse_args(argv)
    limits = dict(LIMITS)
    if args.limits:
        changes = json.loads(args.limits.read_text())
        if not changes.keys() <= LIMITS.keys():
            parser.error("unknown limit")
        limits.update(changes)
    # Test builds are never declared.
    classes = [path for path in args.classes if not path.name.endswith(".test.contract_class.json")]
    rows = [row for path in classes for row in measure(path, limits)]
    rows += [size(limits, name, "calldata_felts", value) for name, value in args.calldata]
    rows += [size(limits, name, "l2_gas", value) for name, value in args.l2_gas]
    if not rows:
        parser.error("nothing to check")
    for row in [("subject", "limit", "measured", "maximum", "used", "verdict"), *rows]:
        print("{:<44} {:<15} {:>13} {:>13} {:>7}  {}".format(*map(str, row)))
    return int(any(row[-1] in ("fail", "not measured") for row in rows))


if __name__ == "__main__":
    sys.exit(main())
