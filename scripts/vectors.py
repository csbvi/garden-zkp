"""Derive the Cairo constants and test data from protocol/v1/vectors.json."""
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(os.environ.get("VECTORS", ROOT / "protocol/v1/vectors.json"))
MODULUS = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001


def constants(encodings):
    seeds = [(tag, size, int(seed)) for tag, entry in encodings["tags"].items()
             if entry["format"] == "H" for size, seed in zip(entry["lengths"], entry["seeds"])]
    empty = [int(root) for root in encodings["trees"]["empty"]]
    if len(empty) != 33 or int(encodings["field"]["modulus"]) != MODULUS:
        raise SystemExit("Unexpected vector constants")
    lines = ["//! Written by scripts/vectors.py from protocol/v1/vectors.json.", "",
             "/// `P(tag, n)` for every list that has a fixed length in the version 1 profile.",
             f"pub const SEEDS: [(felt252, u32, u256); {len(seeds)}] = ["]
    lines += [f"    ('{tag}', {size}, {seed:#x})," for tag, size, seed in seeds]
    lines += ["];", "/// Roots of empty trees, by depth.", "pub const EMPTY: [u256; 33] = ["]
    lines += [f"    {root:#x}," for root in empty]
    return "\n".join(lines + ["];"]) + "\n"


def same(path, text):
    """`scarb fmt` may move line breaks and trailing commas in Cairo files."""
    found = path.read_text()
    if path.suffix == ".cairo":
        found, text = (re.sub(r",(?=[)\]])", "", re.sub(r"\s", "", x)) for x in (found, text))
    return found == text


def limbs(value):
    value = int(value)
    return [value & ((1 << 128) - 1), value >> 128]


def data(encodings):
    """Each line is one felt. A u256 takes two lines, low half first. Each section starts with
    its length and its number of rows."""
    chains = []
    lists = []
    for name in ("sample", "zero", "maximum"):
        for title, record in encodings["records"][name].items():
            if record["format"] != "H":
                continue
            words = [word for _, value in record["fields"] for word in limbs(value)]
            row = [int.from_bytes(record["tag"].encode(), "big"), len(record["fields"]), *words,
                   *limbs(record["hash"])]
            (lists if title.endswith(" list") else chains).append(row)
    rules = [[1 if name == "short" else 0, *(int(value) for _, value in entry["fields"]),
              *limbs(entry["hash"])] for name, entry in encodings["rules"].items()]
    trees = [[case["depth"], len(case["leaves"]), *(word for leaf in case["leaves"] for word in limbs(leaf)),
              *limbs(case["root"])] for case in encodings["trees"]["cases"]
             if len(case["leaves"]) <= 64]  # The vault only builds trees of nodes.
    packing = [[len(case["fields"]), *(int(x) for _, bits, value in case["fields"]
                                       for x in (value, bits)), *limbs(case["word"])]
               for case in encodings["packing"]
               if "word" in case and all(field[1] in (8, 16, 32, 64) for field in case["fields"])]
    field = [[*limbs(case["value"]), int(case["accepted"])] for case in encodings["field"]["cases"]]
    result = []
    for section in (chains, lists, rules, trees, packing, field):
        result += [1 + sum(map(len, section)), len(section)]
        for row in section:
            result += row
    return lines(result)


def lines(values):
    return "".join(f"{value:#x}\n" for value in values)


def flat(entries):
    return [value for entry in entries for value in entry]


def story(vectors):
    """The calls that take a vault through the model's story, with the state after each.

    A step is a code, its arguments in the order of the vault's types, and what it must leave.
    tests/story.cairo reads the same order.
    """
    result = [int(vectors["vault"]["vault"]), int(vectors["vault"]["asset"]),
              len(vectors["story"]) - 1]
    for step in vectors["story"][1:]:
        statement = step.get("statement")
        words = [int(value) for _, value in statement["fields"]] if statement else [0, 0]
        kind = words[1]
        if kind == 6:
            record = [int(value) for _, value in step["key record"]["fields"]]
            row = [1, record[0], *limbs(record[1]), record[2], *flat(map(limbs, record[3:]))]
        elif kind in (1, 2):
            row = [2, *close(step, words)]
        elif kind == 3:
            row = [3, *limbs(words[2]), *limbs(words[3]), *words[4:]]
        elif kind == 4:
            places = (len(words) - 12) // 2
            markers, commitments = words[8:8 + places], words[-1 - places:-1]
            amount, destination, remainder = words[8 + places:11 + places]
            row = [4, words[2], *limbs(words[5]), *limbs(words[6]), words[7], len(markers),
                   *flat(map(limbs, markers)), amount, destination, *limbs(remainder),
                   len(commitments), *flat(map(limbs, commitments)), words[-1]]
        elif kind in (7, 8):
            row = [5, words[2], words[3], words[9], *limbs(words[4]), *flat(map(limbs, words[10:]))]
        elif "scores" in step:
            row = [6, step["day"], int(step["amount"]), *limbs(step["scores"]["hash"])]
        elif step["name"] == "freeze":
            # What the unclosed day held shows in its award.
            row = [7, next(int(dict(later["statement"]["fields"])["day funding"])
                           for later in vectors["story"] if "unclosed day" in later["name"])]
        else:
            raise SystemExit(f"Unknown story step: {step['name']}")
        after = step["after"]
        result += [*row, *(limbs(statement["hash"]) if statement else []),
                   *flat(limbs(after[name]) for name in ("ledger root", "note root", "key root")),
                   int(after["total"]), int(after["paid out"]), after["sequence"]]
    return lines(result)


def rejections(vectors):
    """Closes on one state, each with orders the proof rejects, and a challenge on that state."""
    numbers = {name: int(value) for name, value in vectors["challenge"]["statement"]["fields"]}
    keys = [value for name, value in numbers.items() if name.startswith("promise key")]
    words = [[int(value) for _, value in step["statement"]["fields"]]
             for step in vectors["rejections"]]
    first = vectors["rejections"][0]
    enrolled = [int(value) for _, value in first["lists"][1]["fields"][1:4]]
    # One close shows a marker that a direct collection spent before.
    spent = {int(value) for step, fields in zip(vectors["rejections"], words)
             for place, (_, value) in enumerate(step["lists"][4]["fields"])
             if bits(fields[2], 176, 8) >> place & 1}
    if len(spent) != 1 or len({(*fields[4:7], fields[8]) for fields in words}) != 1:
        raise SystemExit("Expected one shared state for the rejections")
    result = [int(vectors["vault"]["vault"]), int(vectors["vault"]["asset"]),
              *flat(map(limbs, keys)), *flat(map(limbs, enrolled)), *limbs(spent.pop()),
              *limbs(words[0][4]), *limbs(words[0][6]), *limbs(words[0][8]),
              int(first["after"]["paid out"]),
              *limbs(numbers["inbox root"]), *limbs(vectors["challenge"]["statement"]["hash"]),
              len(words)]
    for step, fields in zip(vectors["rejections"], words):
        row = [*close(step, fields), *limbs(step["statement"]["hash"])]
        result += [len(row), *row]
    return lines(result)


def close(step, words):
    """What happens during the day, then the arguments of its close."""
    deposits, _, _, decisions, markers = ([int(value) for _, value in entry["fields"]]
                                          for entry in step["lists"])
    size = len(deposits) * 3 // 4
    amounts = [bits(deposits[i // 3], 64 * (i % 3), 64) for i in range(size)]
    credits = [[amount, *limbs(target)] for amount, target in zip(amounts, deposits[-size:])
               if amount]
    settled = [[bits(head, 0, 32) - 1, bits(head, 32, 32), bits(head, 64, 8), *limbs(score)]
               for head, _, score in zip(*[iter(decisions)] * 3) if head]
    numbers, totals, _, catalog, _, inbox, _, ledger, batch, snapshot, bulletin = words[2:13]
    return [words[1], bits(numbers, 64, 32), bits(totals, 64, 64), len(credits), *flat(credits),
            len(settled), *flat(settled), *limbs(catalog), *limbs(inbox),
            *limbs(ledger), bits(totals, 128, 64), *limbs(batch), *limbs(snapshot),
            *limbs(bulletin), bits(numbers, 96, 64), bits(numbers, 160, 16), len(settled),
            len(markers), *flat(map(limbs, markers))]


def bits(word, first, size):
    return word >> first & (1 << size) - 1


def main():
    if sys.argv[1:] not in ([], ["--write"]):
        raise SystemExit("usage: python3 scripts/vectors.py [--write]")
    vectors = json.loads(SOURCE.read_text())
    encodings = vectors["encodings"]
    for path, text in ((ROOT / "src/constants.cairo", constants(encodings)),
                       (ROOT / "tests/vectors.txt", data(encodings)),
                       (ROOT / "tests/story.txt", story(vectors)),
                       (ROOT / "tests/rejections.txt", rejections(vectors))):
        if sys.argv[1:]:
            path.write_text(text)
        elif not path.is_file() or not same(path, text):
            raise SystemExit(f"{path.name} differs from the vectors. Review, then use --write.")
    print("Constants and test data match the protocol vectors.")


if __name__ == "__main__":
    main()
