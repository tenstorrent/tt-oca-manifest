# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""Check that the OCA validator library needs no symbol from outside itself.

    python3 validators/oca/lib/scripts/check_undefined_symbols.py \
            --nm riscv64-unknown-elf-nm \
            validators/oca/build/lib/liboca_validator.a

The library is freestanding. A consumer is not required to link a C standard
library or compiler runtime, so every symbol an object of the library refers
to must be defined by an object of the library. This lists each symbol that is
not, with the object that refers to it.

A compiler adds such a reference without the source naming the function. Two
ways it does, and what to write instead:

  * A structure copied, cleared or initialised as a whole can become a call to
    memcpy() or memset(). Fill it field by field, or make a table of constants
    `static const`.
  * On a 32-bit target, a 64-bit division or remainder by a value that is not
    a constant becomes a call to __udivdi3() or __umoddi3(). Take it at size_t
    width once the value is known to fit.

Which calls a compiler makes depends on the target, the compiler and its
flags, so run this on the objects of the build that ships, with that
toolchain's nm.

Why CI runs this and pytest does not
------------------------------------
Only the target's compiler shows which calls it adds. The tests build for the
host, which is 64-bit and links a C library, so a host build does not show
what a 32-bit freestanding one refers to. CI runs this on every configuration
it builds for 32-bit RISC-V. Reading nm's output and reporting are separate
from running nm, so both are unit-tested without a cross compiler.

Exit codes: 0 nothing is needed from outside, 1 at least one symbol is, 2 nm
failed or listed no symbols.
"""

from __future__ import annotations

import argparse
import shlex
import subprocess
import sys


# nm's type letters for a symbol an object refers to and does not define: U,
# and w or v for a weak reference. A weak reference links without a definition
# and then reads as address zero, so it is held to the same rule.
UNDEFINED_TYPES = frozenset("Uwv")

# nm gives most local symbols a lower-case letter. u is lower-case and not
# local: a unique global definition, which other objects can link to. GNU
# nm's i, an indirect function, is not counted; leaving it out can only fail
# a library, never pass one.
UNIQUE_GLOBAL_TYPE = "u"

ADVICE = (
    "A consumer is not required to link a C standard library or compiler\n"
    "runtime, so the library must define every symbol it refers to. Where the\n"
    "source does not name a symbol above, the compiler added the call; the top\n"
    "of this script says which code becomes one and what to write instead.")


class NmError(Exception):
    """nm could not be run, failed, or wrote something other than its portable format."""


def parse_nm_output(text):
    """The symbols `nm -A -P` lists, by the object that holds them.

    Returns {object: (names other objects can link to, names referred to)}.
    Each line is "<object>: <name> <type> [<value> <size>]", where <object> is
    a file, or "archive[member]" for a member of an archive. A local symbol is
    in neither set: it cannot satisfy another object's reference.
    """
    symbols = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        holder, separator, fields = line.rpartition(": ")
        words = fields.split()
        if not separator or len(words) < 2 or len(words[1]) != 1:
            raise NmError(f"not a line of `nm -A -P` output: {line!r}")
        name, kind = words[0], words[1]
        linkable, referred = symbols.setdefault(holder, (set(), set()))
        if kind in UNDEFINED_TYPES:
            referred.add(name)
        elif kind.isupper() or kind == UNIQUE_GLOBAL_TYPE:
            linkable.add(name)
    return symbols


def outside_references(symbols):
    """Each (object, name) an object refers to and no object defines, sorted."""
    linkable = set()
    for names, _ in symbols.values():
        linkable |= names
    return sorted((holder, name)
                  for holder, (_, referred) in symbols.items()
                  for name in referred - linkable)


def format_report(symbols, missing):
    """Render the result as the text the operator reads. Pure function."""
    if not missing:
        return (f"PASS: no symbol is needed from outside the library "
                f"(objects read: {len(symbols)})")
    lines = [f"{holder} needs {name}" for holder, name in missing]
    names = sorted({name for _, name in missing})
    lines.append(f"FAIL: needed from outside the library: {', '.join(names)}")
    lines.append(ADVICE)
    return "\n".join(lines)


def read_symbols(nm, files):
    """Run nm on files and return what parse_nm_output() makes of its output."""
    command = [*nm, "-A", "-P", *files]
    try:
        completed = subprocess.run(command, capture_output=True, text=True)
    except OSError as exc:
        raise NmError(f"could not run {shlex.join(command)}: {exc}") from exc
    if completed.returncode != 0:
        raise NmError(f"{shlex.join(command)} failed:\n{completed.stderr.strip()}")
    return parse_nm_output(completed.stdout)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check that the library needs no symbol from outside itself.")
    parser.add_argument("--nm", default="nm",
                        help="the nm of the toolchain that built the objects, "
                             "such as riscv64-unknown-elf-nm (default: nm)")
    parser.add_argument("files", nargs="+", metavar="FILE",
                        help="every object of the library, or an archive of them")
    args = parser.parse_args(argv)

    try:
        symbols = read_symbols(shlex.split(args.nm), args.files)
    except NmError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not symbols:
        print("error: nm listed no symbols, so nothing was checked", file=sys.stderr)
        return 2

    missing = outside_references(symbols)
    print(format_report(symbols, missing))
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
