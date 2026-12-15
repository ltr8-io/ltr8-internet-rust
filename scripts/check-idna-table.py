"""Holds the library's IDNA property of every code point to the hub's derivation of it.

The hub's `conformance/tools/names.py` computes RFC 5892 section 3's algorithm over Python's
`unicodedata`, which is of Unicode 15.1 in Python 3.13, the ceiling of the suite. The library's is
of the version of ltr8-unicode-identifier's tables. The two may part on a code point assigned
since, and nowhere else. This lists the code points on which they part by what the derivation says
of them, and fails where one is not unassigned in the derivation's own Unicode.

usage: check-idna-table.py OURS HUB_TOOLS_DIR
  OURS is the output of `cargo run --release --example idna_table`.
"""

import sys
import unicodedata
from collections import Counter

ours = open(sys.argv[1], encoding="ascii").read().split("\n")
table, version = ours[0], ours[1]
sys.path.insert(0, sys.argv[2])
import names  # noqa: E402

letter = {"PVALID": "P", "CONTEXTJ": "J", "CONTEXTO": "O", "DISALLOWED": "D", "UNASSIGNED": "U"}
assert len(table) == 0x110000, len(table)
parted = Counter()
unexplained = []
for point in range(0x110000):
    theirs = letter[names.derived_property(point)]
    if table[point] != theirs:
        parted[(table[point], theirs)] += 1
        # Assigned since the derivation's Unicode: it says unassigned and the library does not.
        if not (theirs == "U" and unicodedata.category(chr(point)) == "Cn"):
            unexplained.append(point)
print(f"library Unicode {version}, derivation Unicode {unicodedata.unidata_version}")
print(f"code points on which they part: {sum(parted.values())}, by (library, derivation): {dict(parted)}")
if unexplained:
    print("parted for no assignment:", " ".join(f"U+{point:04X}" for point in unexplained[:50]))
    sys.exit(1)
print("each is a code point that the derivation's Unicode leaves unassigned")
