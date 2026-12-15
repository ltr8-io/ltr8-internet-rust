"""Plants one wrong answer of each kind the reader compares, or a fault of layout, in a copy of the
hub's suite, and prints the id of each case it changed, or the name of the file, one a line.

usage: plant-answers.py answers|layout HUB_CASES_DIR OUT_DIR
"""

import json
import shutil
import sys
from pathlib import Path



def load(directory: Path):
    return [(p, json.loads(p.read_text(encoding="ascii"))) for p in sorted(directory.glob("*.json"))]


def params(case):
    return case.get("accepted", {}).get("parameters", {}) if isinstance(case.get("accepted"), dict) else {}


def answers(loaded, tools):
    taken: set[str] = set()
    past_the_end: list[str] = []
    touched: set[Path] = set()
    planted: list[str] = []

    def lone(value):
        # A text written as an array of code points, which the port skips: no reader names it.
        if isinstance(value, list):
            return all(isinstance(item, int) for item in value) or any(lone(item) for item in value)
        if isinstance(value, dict):
            return any(lone(item) for item in value.values())
        return False

    def plant(label, fits, mutate):
        for path, data in loaded:
            for case in data["cases"]:
                if case["id"] not in taken and not lone(case.get("input")) and not lone(case.get("value")) and fits(case):
                    mutate(case)
                    taken.add(case["id"])
                    touched.add(path)
                    planted.append(case["id"])
                    return
        raise SystemExit(f"no case to plant: {label}")

    octets = lambda c: "octets" in c
    refusal = lambda c: isinstance(c.get("refused"), dict)
    accepted = lambda c, fmt: c["format"] == fmt and "accepted" in c and not octets(c)

    def key(name):
        return lambda c: c["accepted"].update({name: tweak(c["accepted"][name])})

    def tweak(value):
        if isinstance(value, bool):
            return not value
        if isinstance(value, int):
            return value + 1
        if isinstance(value, list):
            return value + ["x"]
        return value + "x"

    # The value of each format that reads one, one member of it at a time.
    for fmt in ["ipv4", "ipv6", "eui48", "eui64", "punycode"]:
        plant(f"the value of {fmt}", lambda c, f=fmt: accepted(c, f), lambda c: c.update(accepted=tweak(c["accepted"])))
    for fmt in ["cidr4", "cidr6"]:
        plant(f"the address of {fmt}", lambda c, f=fmt: accepted(c, f), key("address"))
        plant(f"the prefix length of {fmt}", lambda c, f=fmt: accepted(c, f), key("prefix_length"))
    plant("the ascii of a host name", lambda c: accepted(c, "host-name"), key("ascii"))
    plant("the unicode of a host name", lambda c: accepted(c, "host-name"), key("unicode"))
    plant("the kind of a host", lambda c: accepted(c, "host") and c["accepted"]["kind"] == "ipv4", lambda c: c["accepted"].update(kind="ipv6"))
    plant("the octets of a host", lambda c: accepted(c, "host") and c["accepted"]["kind"] == "ipv6", key("octets"))
    plant("the name of a host", lambda c: accepted(c, "host") and c["accepted"]["kind"] == "name", key("ascii"))
    plant("the port of a host and port", lambda c: accepted(c, "host-port") and "port" in c["accepted"], key("port"))
    plant("a host and port with no port", lambda c: accepted(c, "host-port") and "port" not in c["accepted"], lambda c: c["accepted"].update(port=1))
    plant("the host of a host and port", lambda c: accepted(c, "host-port") and c["accepted"]["host"]["kind"] == "name", lambda c: c["accepted"]["host"].update(unicode="x"))
    plant("the local part of a mailbox", lambda c: accepted(c, "mailbox"), key("local_part"))
    plant("the domain of a mailbox", lambda c: accepted(c, "mailbox"), key("domain"))
    for fmt in ["uri-reference", "iri-reference"]:
        plant(f"the path of {fmt}", lambda c, f=fmt: accepted(c, f), key("path"))
        plant(f"the scheme of {fmt}", lambda c, f=fmt: accepted(c, f) and "scheme" in c["accepted"], key("scheme"))
        plant(f"the host of {fmt}", lambda c, f=fmt: accepted(c, f) and "host" in c["accepted"], key("host"))
        plant(f"the host kind of {fmt}", lambda c, f=fmt: accepted(c, f) and "host_kind" in c["accepted"], lambda c: c["accepted"].update(host_kind="x"))
        plant(f"the query of {fmt}", lambda c, f=fmt: accepted(c, f) and "query" in c["accepted"], key("query"))
        plant(f"the fragment of {fmt}", lambda c, f=fmt: accepted(c, f) and "fragment" in c["accepted"], key("fragment"))
        plant(f"the port of {fmt}", lambda c, f=fmt: accepted(c, f) and "port" in c["accepted"], key("port"))
        plant(f"the userinfo of {fmt}", lambda c, f=fmt: accepted(c, f) and "userinfo" in c["accepted"], key("userinfo"))
        plant(f"the relative of {fmt}", lambda c, f=fmt: accepted(c, f), key("relative"))
    plant("the level of a template", lambda c: accepted(c, "uri-template"), key("level"))
    plant("the variables of a template", lambda c: accepted(c, "uri-template") and c["accepted"]["variables"], lambda c: c["accepted"].update(variables=c["accepted"]["variables"][::-1] + ["x"]))
    # The text written.
    for fmt in ["ipv4", "ipv6", "cidr4", "cidr6", "eui48", "eui64", "host-name", "host", "host-port", "punycode"]:
        plant(f"the text written of {fmt}", lambda c, f=fmt: accepted(c, f) and isinstance(c.get("written"), str), lambda c: c.update(written=c["written"] + "x"))
    plant("a text written for a value", lambda c: c["format"] == "uri-template-expansion" and isinstance(c.get("written"), str), lambda c: c.update(written=c["written"] + "x"))
    plant("a text written for an address", lambda c: "value" in c and c["format"] == "ipv6" and isinstance(c.get("written"), str), lambda c: c.update(written=c["written"] + "x"))
    # A verdict.
    plant("an accepted text that is refused", lambda c: accepted(c, "ipv4"), lambda c: c.pop("accepted") and None or (c.pop("written", None), c.update(refused={"reason": "UNEXPECTED_END", "index": 0})))
    plant("a refused text that is accepted", lambda c: refusal(c) and c["format"] == "eui48" and "reason" in c["refused"] and not octets(c), lambda c: (c.pop("refused"), c.update(accepted="000000000000", written="00-00-00-00-00-00")))
    # The reason, its index, and the constraint.
    reasons = {
        "ipv4": ["UNEXPECTED_CHARACTER", "UNEXPECTED_END"],
        "mailbox": ["MISSING_AT", "SECOND_AT"],
        "uri-template": ["LITERAL", "MODIFIER"],
        "punycode": ["DIGIT", "TRUNCATED"],
        "host-name": ["EMPTY", "TRAILING_DOT"],
    }
    def other(case):
        now = case["refused"]["reason"]
        case["refused"]["reason"] = next(r for r in reasons[case["format"]] if r != now)
    for fmt in reasons:
        plant(f"the reason of {fmt}", lambda c, f=fmt: refusal(c) and c["format"] == f and "reason" in c["refused"] and "index" in c["refused"] and not octets(c) and c["refused"]["reason"] in reasons[f], other)
        plant(f"the index of {fmt}", lambda c, f=fmt: refusal(c) and c["format"] == f and "index" in c["refused"] and not octets(c), lambda c: c["refused"].update(index=c["refused"]["index"] + 1))
    plant("a reason with no index", lambda c: refusal(c) and c["format"] == "host-name" and c["refused"].get("reason") == "NAME_TOO_LONG", lambda c: c["refused"].update(index=0))
    plant("a reason with an index that has none", lambda c: refusal(c) and c["format"] == "mailbox" and c["refused"].get("reason") == "LOCAL_PART_TOO_LONG", lambda c: c["refused"].update(index=0))
    plant("a reason of octets", lambda c: refusal(c) and octets(c) and c["format"] == "host-name" and c["refused"]["reason"] == "CHARACTER_NOT_PERMITTED", lambda c: c["refused"].update(reason="EMPTY_LABEL"))
    plant("an index of octets", lambda c: refusal(c) and octets(c) and "index" in c["refused"], lambda c: c["refused"].update(index=c["refused"]["index"] + 1))
    plant(
        "an index of octets past the end",
        lambda c: refusal(c) and octets(c) and "index" in c["refused"],
        lambda c: c["refused"].update(index=len(c["octets"]) // 2 + 1),
    )
    past_the_end.append(planted[-1])
    plant("an index past the end of a text", lambda c: refusal(c) and not octets(c) and isinstance(c.get("input"), str) and "index" in c["refused"], lambda c: c["refused"].update(index=len(c["input"]) + 1))
    past_the_end.append(planted[-1])
    other_constraint = {"within": "excluding", "excluding": "within", "allow_idn": "allow_no_port", "allow_no_port": "allow_idn", "min_port": "max_port", "max_port": "min_port", "min_length": "max_length", "max_length": "min_length", "min_prefix": "max_prefix", "max_prefix": "min_prefix", "schemes": "allow_relative", "allow_relative": "schemes", "allow_fragment": "schemes", "max_level": "min_length", "zero_host_bits": "within"}
    for name in ["within", "excluding", "allow_idn", "allow_no_port", "min_port", "max_port", "min_length", "max_length", "min_prefix", "max_prefix", "schemes", "allow_relative", "allow_fragment", "max_level", "zero_host_bits"]:
        plant(f"the constraint {name}", lambda c, n=name: refusal(c) and c["refused"].get("constraint") == n, lambda c: c["refused"].update(constraint=other_constraint[c["refused"]["constraint"]]))
    # The options.
    plant("a refusal of options that are made", lambda c: refusal(c) and c["refused"].get("options") is True and "input" not in c, lambda c: c.update(options={}))
    plant("a refusal of the options of an address", lambda c: refusal(c) and c["refused"].get("options") is True and c["format"] == "ipv6", lambda c: c.update(options={}))
    # The expansion and the writer's reasons.
    plant("an expansion refused", lambda c: refusal(c) and c["format"] == "uri-template-expansion" and c["refused"].get("reason") == "PREFIX_OF_COMPOSITE", lambda c: (c.pop("refused"), c.update(written="x")))
    plant("a writer's refusal", lambda c: refusal(c) and c["format"] == "punycode" and "value" in c, lambda c: (c.pop("refused"), c.update(written="x")))

    for path, data in loaded:
        if path in touched:
            path.write_text(tools.dump_family(data["family"], data["about"], data["cases"]), encoding="ascii")
    return [f"{id}\tpast the end" if id in past_the_end else id for id in planted]


def layout(files):
    notes = []
    one, two = files[0], files[1]
    lines = one.read_text(encoding="ascii").split("\n")
    first = json.loads(lines[1].rstrip(","))
    second = json.loads(lines[2].rstrip(","))
    second["id"] = first["id"]
    lines[2] = json.dumps(second) + ("," if lines[2].endswith(",") else "")
    one.write_text("\n".join(lines), encoding="ascii")
    notes.append(f"{one.name}: {first['id']} appears twice")
    raw = two.read_bytes()
    two.write_bytes(raw.replace(b'"about": "', b'"about": "\xc3\xa9', 1))
    notes.append(f"{two.name}: neither printable ASCII nor a line feed")
    return notes


def main():
    kind, source, out = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(source, out)
    if kind == "layout":
        notes = layout(sorted(out.glob("*.json")))
    else:
        import importlib.util

        spec = importlib.util.spec_from_file_location("ltr8cases", sys.argv[4])
        tools = importlib.util.module_from_spec(spec)
        sys.modules["ltr8cases"] = tools
        spec.loader.exec_module(tools)
        notes = answers(load(out), tools)
    print("\n".join(notes))


main()
