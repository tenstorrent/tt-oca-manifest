# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""The OpenSSL the validator's host harness needs, and what this host has.

The harness verifies ML-DSA-87, which OpenSSL provides from the version the
validator Makefile names. The tests that build the harness skip on a host
without it, or fail when the validator is required, and say why.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess

from oca_fixtures import build_config


def minimum_version() -> str:
    """OPENSSL_MIN_VERSION from the validator Makefile, where it is set."""
    with open(os.path.join(build_config.VALIDATOR_DIR, "Makefile")) as handle:
        return re.search(r"^OPENSSL_MIN_VERSION \?= (\S+)$", handle.read(), re.M).group(1)


def too_old_reason() -> str | None:
    """Why the OpenSSL pkg-config finds cannot build the harness, or None when
    it can, or when pkg-config knows of none and the build finds its own."""
    minimum = minimum_version()
    if (subprocess.run(["pkg-config", "--exists", "openssl"]).returncode == 0
            and subprocess.run(["pkg-config", f"--atleast-version={minimum}",
                                "openssl"]).returncode != 0):
        found = subprocess.run(["pkg-config", "--modversion", "openssl"],
                               capture_output=True, text=True).stdout.strip()
        return (f"the OCA validator CLI needs OpenSSL {minimum} or later for "
                f"ML-DSA; pkg-config reports {found}")
    return None


def pkg_config_flags(option: str) -> list[str]:
    """What pkg-config gives for OpenSSL under one option, `--cflags` or
    `--libs`, as compiler arguments."""
    found = subprocess.run(["pkg-config", option, "openssl"], capture_output=True, text=True)
    assert found.returncode == 0, found.stderr
    return shlex.split(found.stdout)
