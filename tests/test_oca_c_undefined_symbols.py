# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""Unit coverage for `check_undefined_symbols.py`, and the CI step that runs it.

CI runs that script on the library built for 32-bit RISC-V, where a
compiler-added call into a C library or the compiler's runtime library shows as
a symbol no object defines. A checker that stopped reading nm's output would
pass every library, so its reading is held here to written-out listings, and
the whole script to objects compiled for the host, one of which calls a
function nothing defines.
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys

import pytest
from ruamel.yaml import YAML

from oca_fixtures.build_config import PROJECT_ROOT
from oca_fixtures.generator import LIB_DIR, require_tools
from oca_fixtures.toolchain import C_COMPILER

CHECKER = os.path.join(LIB_DIR, "scripts", "check_undefined_symbols.py")
WORKFLOW = os.path.join(PROJECT_ROOT, ".github", "workflows", "ci.yml")

# caller.c refers to outside_helper and nothing else. Keep both sources free of
# anything a host compiler turns into a library call, or the two objects
# together no longer pass.
CALLER_SOURCE = "int outside_helper(int);\nint caller(int x) { return outside_helper(x) + 1; }\n"
HELPER_SOURCE = "int outside_helper(int x) { return x * 3; }\n"


def load_script(path, name):
    """Import a standalone script by path; it is not on any package path."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checker = load_script(CHECKER, "oca_check_undefined_symbols")


def missing_from(listing):
    """What the checker reports for a listing in nm's portable format."""
    return checker.outside_references(checker.parse_nm_output(listing))


def compile_object(directory, name, source):
    """Compile source for the host and return the object's path."""
    require_tools(C_COMPILER[0], "nm")
    path = directory / f"{name}.c"
    path.write_text(source)
    obj = directory / f"{name}.o"
    subprocess.run([*C_COMPILER, "-std=c99", "-c", str(path), "-o", str(obj)], check=True)
    return str(obj)


def run_checker(*files):
    """Run the script on files with the host's nm."""
    return subprocess.run([sys.executable, CHECKER, *files], capture_output=True, text=True)


def cross_build_commands():
    """The shell text of every step of CI's cross-build job."""
    with open(WORKFLOW) as handle:
        steps = YAML(typ="safe").load(handle)["jobs"]["cross-build"]["steps"]
    return "\n".join(step.get("run", "") for step in steps)


@pytest.mark.parametrize("listing,missing", [
    # A call into the compiler's runtime library and one into the C library.
    ("payload.o: oca_check_payload_at T 00000000 0000030e\n"
     "payload.o: __umoddi3 U         \n"
     "parser.o: memcpy U         \n",
     [("parser.o", "memcpy"), ("payload.o", "__umoddi3")]),
    # A reference that another object of the library defines is not reported.
    ("payload.o: oca_hash_algorithm U         \n"
     "algorithms.o: oca_hash_algorithm T 00000000 00000020\n",
     []),
    # A weak or read-only definition satisfies a reference too.
    ("parser.o: guard_ref V 0 4\nparser.o: guard U\n"
     "oca_validator.o: guard R 0 1\nidentity.o: guard_ref U\n",
     []),
    # A member of an archive is named with its archive.
    ("liboca_validator.a[parser.o]: memcpy U         \n",
     [("liboca_validator.a[parser.o]", "memcpy")]),
    # Apple's nm: every C name carries an underscore, and values are always printed.
    ("caller.o: _caller T 0 0\ncaller.o: _outside_helper U 0 0\ncaller.o: ltmp0 t 0 0\n",
     [("caller.o", "_outside_helper")]),
])
def test_a_symbol_is_reported_only_when_no_object_defines_it(listing, missing):
    assert missing_from(listing) == missing


@pytest.mark.parametrize("kind", ["w", "v"])
def test_a_weak_reference_nothing_defines_is_reported(kind):
    """It links, and then reads as address zero."""
    assert missing_from(f"parser.o: optional_hook {kind}\n") == [("parser.o", "optional_hook")]
    assert missing_from(f"parser.o: optional_hook {kind}\n"
                        "board.o: optional_hook T 0 8\n") == []


@pytest.mark.parametrize("kind", ["t", "d", "r", "b"])
def test_a_local_symbol_does_not_satisfy_another_objects_reference(kind):
    """A static function in one file is not what another file's call links to."""
    listing = f"payload.o: helper U\nparser.o: helper {kind} 0 8\n"
    assert missing_from(listing) == [("payload.o", "helper")]


@pytest.mark.parametrize("line", [
    "0000000000000000 T oca_validate",          # nm's default format
    "parser.o:0000000000000000 T oca_validate",  # the default format under -A
    "parser.o:",                                 # a file heading, without -A
    "parser.o: memcpy",                          # no type
    "parser.o: memcpy UND",                      # not a type letter
])
def test_output_in_another_format_is_refused_not_read_as_clean(line):
    with pytest.raises(checker.NmError):
        checker.parse_nm_output(line + "\n")


def test_the_report_names_each_object_and_symbol():
    symbols = checker.parse_nm_output(
        "parser.o: memcpy U\npayload.o: __umoddi3 U\npayload.o: memcpy U\n"
        "payload.o: oca_check_payload_at T 0 8\n")
    report = checker.format_report(symbols, checker.outside_references(symbols))
    assert "parser.o needs memcpy" in report
    assert "payload.o needs __umoddi3" in report
    assert "FAIL: needed from outside the library: __umoddi3, memcpy" in report


def test_the_report_of_a_clean_library_says_how_many_objects_were_read():
    symbols = checker.parse_nm_output(
        "payload.o: oca_hash_algorithm U\nalgorithms.o: oca_hash_algorithm T 0 8\n")
    report = checker.format_report(symbols, checker.outside_references(symbols))
    assert report == "PASS: no symbol is needed from outside the library (objects read: 2)"


def test_an_object_that_calls_an_undefined_function_fails_the_script(tmp_path):
    caller = compile_object(tmp_path, "caller", CALLER_SOURCE)
    completed = run_checker(caller)
    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert f"{caller} needs " in completed.stdout
    assert "outside_helper" in completed.stdout

    helper = compile_object(tmp_path, "helper", HELPER_SOURCE)
    completed = run_checker(caller, helper)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "objects read: 2" in completed.stdout


def test_an_archive_is_read_member_by_member(tmp_path):
    require_tools("ar")
    caller = compile_object(tmp_path, "caller", CALLER_SOURCE)
    helper = compile_object(tmp_path, "helper", HELPER_SOURCE)
    short = str(tmp_path / "libshort.a")
    whole = str(tmp_path / "libwhole.a")
    subprocess.run(["ar", "rcs", short, caller], check=True)
    subprocess.run(["ar", "rcs", whole, caller, helper], check=True)

    completed = run_checker(short)
    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert f"{short}[caller.o] needs " in completed.stdout
    assert run_checker(whole).returncode == 0


def test_a_failure_to_read_symbols_is_not_a_pass(tmp_path):
    """Exit 2 is a setup failure, distinct from exit 1 meaning a symbol is
    needed, and never the 0 of a library that was read and found clean."""
    require_tools("nm")
    not_an_object = tmp_path / "text.o"
    not_an_object.write_text("not an object file\n")
    assert run_checker(str(not_an_object)).returncode == 2
    assert run_checker(str(tmp_path / "absent.o")).returncode == 2
    assert checker.main(["--nm", "no-such-nm-anywhere", str(not_an_object)]) == 2


def test_ci_checks_each_archive_it_builds_for_the_target():
    """The check needs the target's compiler, so CI's cross build is the only
    place it runs on the library. Taking it out of that job leaves no gate."""
    commands = cross_build_commands()
    assert re.search(r'check_undefined_symbols\.py --nm \$cross-nm "\$archive"', commands), commands
