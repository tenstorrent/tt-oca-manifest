# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""Every digest site refuses a hash row whose size is not its type's.

The library sizes every digest it takes, compares and chains from its hash
table's row. HASH_DIGEST_SIZE() holds each row within the digest buffers at
compile time, but a row read wrong at run time, by a fault or a corrupted
image, must still be refused where it is used: a short size would compare
only part of each digest, and a zero size none of it.

The unit test test_every_digest_site_holds_the_hash_row_to_its_type checks
each site against the row of the hash its fixtures use: SHA2-256 when the
build enables it, and SHA2-384 otherwise. These tests build the unit tests
against a copy of the library with one row rewritten past HASH_DIGEST_SIZE()
to another size, and require that test to pass there. The rest of the suite
fails against such a row, as it should, and is not judged.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

import pytest

from oca_fixtures import build_config
from oca_fixtures.toolchain import C_COMPILER

REQUIRE_VALIDATOR_ENV = "TT_BOOT_MANIFEST_REQUIRE_VALIDATOR"
SITE_TEST = "test_every_digest_site_holds_the_hash_row_to_its_type"


class Row:
    """One hash's row of algorithms.c, and the changes to the default build
    configuration under which the unit tests' fixtures use that hash."""

    def __init__(self, type_text, digest_size, config_changes):
        self.type_text = type_text
        self.pattern = re.compile(
            rf"\{{ {type_text}, HASH_DIGEST_SIZE\({digest_size}u\) \}}")
        self.config_changes = config_changes


ROWS = {
    "sha2-256": Row("OCA_HASH_TYPE_SHA2_256", 32, {}),
    "sha2-384": Row("OCA_HASH_TYPE_SHA2_384", 48, {"hash.sha2_256": False}),
}

# Each row with the sizes it is rewritten to: none, one byte, one byte short,
# and the other hash's size.
WRONG_SIZES = [pytest.param(name, size, id=f"{name}-as-{size}")
               for name, sizes in (("sha2-256", (0, 1, 31, 48)),
                                   ("sha2-384", (0, 1, 47, 32)))
               for size in sizes]


def require_tools(*tools):
    """Skip when a tool is missing, or fail under the validator-required setting."""
    missing = [tool for tool in tools if shutil.which(tool) is None]
    if missing:
        reason = f"needs {', '.join(missing)}"
        if os.environ.get(REQUIRE_VALIDATOR_ENV):
            pytest.fail(f"{reason} ({REQUIRE_VALIDATOR_ENV} is set)")
        pytest.skip(reason)


def validator_with_row_size(tmp_path, row, size) -> str:
    """A copy of the validator whose row for one hash carries size, unchecked,
    with the build configuration that makes the unit tests use that hash."""
    copy = tmp_path / "oca"
    shutil.copytree(build_config.VALIDATOR_DIR, copy,
                    ignore=shutil.ignore_patterns("build", "__pycache__"))
    table = copy / "lib" / "algorithms.c"
    text, count = row.pattern.subn(f"{{ {row.type_text}, {size}u }}", table.read_text())
    assert count == 1, f"the {row.type_text} row of algorithms.c has changed shape"
    table.write_text(text)
    (copy / "board.toml").write_text(build_config.config_text(row.config_changes))
    return str(copy)


def site_test_verdict(validator_dir) -> str:
    """The unit-test driver's line for the digest-site test."""
    result = subprocess.run(["make", "-C", validator_dir, "CONFIG=board.toml", "unit_test"],
                            capture_output=True, text=True,
                            env={**os.environ, "PYTHON": sys.executable})
    lines = [line for line in (result.stdout + result.stderr).splitlines()
             if line.endswith(f": {SITE_TEST}")]
    assert len(lines) == 1, result.stdout + result.stderr
    return lines[0]


@pytest.mark.parametrize("name, size", WRONG_SIZES)
def test_every_digest_site_refuses_a_hash_row_of_the_wrong_size(tmp_path, name, size):
    require_tools("make", C_COMPILER[0], "pkg-config")
    assert site_test_verdict(validator_with_row_size(tmp_path, ROWS[name], size)) \
        == f"PASS: {SITE_TEST}"


@pytest.mark.parametrize("name", sorted(ROWS))
def test_the_rewrite_reaches_the_table(tmp_path, name):
    """The verdict above is only worth having if the copy really holds the
    rewritten row, so the copy's row is read back."""
    row = ROWS[name]
    copy = validator_with_row_size(tmp_path, row, 31)
    with open(os.path.join(copy, "lib", "algorithms.c")) as handle:
        text = handle.read()
    assert f"{{ {row.type_text}, 31u }}" in text
    assert not row.pattern.search(text)
