# Summarise a tox run (captured to a file) as the last output of a CI leg:
# per tox env, the pytest summary and every skipped test grouped by reason,
# then the tests skipped in EVERY env of the leg (i.e. never executed).
# tox.ini's factor envs gate optional dependencies (crypto = cryptography,
# contrib_crypto = pycrypto + ecdsa, nocrypto = neither), so a test skipped in
# one env runs in the sibling env that installs its dependency.
# Python 2.7/3.x compatible (runs on every Travis leg's interpreter).
from __future__ import print_function

import collections
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
ENV_START = re.compile(r"^(\S+) run-test: commands\[0\]")
SKIP = re.compile(r"^SKIP \[(\d+)\] (\S+?:\d+): (.*)$")
SUMMARY = re.compile(r"^=+ (.*\b(passed|failed|error)\b.*) =+$")


def main(path):
    order = []
    summaries = {}
    skips = collections.OrderedDict()
    env = None
    with open(path) as log:
        for raw in log:
            line = ANSI.sub("", raw).strip()
            match = ENV_START.match(line)
            if match:
                env = match.group(1)
                order.append(env)
                skips[env] = []
                continue
            if env is None:
                continue
            match = SKIP.match(line)
            if match:
                skips[env].append(
                    (match.group(2), match.group(3), int(match.group(1)))
                )
                continue
            match = SUMMARY.match(line)
            if match:
                summaries[env] = match.group(1)

    print("==== SEAL TEST REPORT (python %s) ====" % sys.version.split()[0])
    print(
        "Skips are tox.ini optional-dependency gates: crypto installs "
        "cryptography; contrib_crypto installs pycrypto+ecdsa; nocrypto "
        "installs neither."
    )
    for name in order:
        print("%s: %s" % (name, summaries.get(name, "NO PYTEST SUMMARY")))
        by_reason = collections.OrderedDict()
        for loc, reason, count in sorted(skips[name]):
            entry = by_reason.setdefault(reason, [0, []])
            entry[0] += count
            entry[1].append(loc)
        for reason, (count, locs) in by_reason.items():
            ran_in = [
                other
                for other in order
                if not set(locs) & set(loc for loc, _, _ in skips[other])
            ]
            print(
                "  skipped %d [%s] (executed in: %s): %s"
                % (count, reason, ", ".join(ran_in) or "NONE", ", ".join(locs))
            )
    never = set()
    if order:
        never = set.intersection(
            *[set(loc for loc, _, _ in skips[name]) for name in order]
        )
    print(
        "Tests skipped in every env of this leg (never executed): %s"
        % (", ".join(sorted(never)) or "none")
    )


if __name__ == "__main__":
    main(sys.argv[1])
