# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The images a deployment runs, for the daily stack scan.

``.github/workflows/stack-scan.yml`` scans each image this prints, once a day,
and uploads the fixable findings to code scanning, so a finding opens an alert
when it appears and the alert closes by itself once a rebuilt image no longer
has it.

The list comes from :func:`scripts.image_inventory.collect_references`, the
parser the licence gate and the SBOM already share, so the scan sees exactly the
images they do. It keeps the compose ``image:`` references and leaves out:

* Hegemony's own images. A checkout does not say which version is published, so
  they are listed only when ``--release`` names one (below).
* The stepped Temporal upgrade images (``docker-compose.temporal-upgrade.yml``).
  They are pinned by digest on purpose and run once, during an upgrade; a daily
  scan of fixed bytes would report the same findings forever.
* References whose tag is a required variable (``${VAR:?...}``): there is no
  version to scan until an operator sets one.

A ``${VAR:-default}`` or ``${VAR-default}`` tag is scanned at its default, the
version a deployment gets unless it overrides it.

Prints one ``<category> <image> <repository>`` line per image. The category is
a stable slug of the image name without its version, so a version bump keeps
the alert history of the image rather than starting a new one. The repository is
the image without its tag: the workflow resolves the tag to a digest and scans
``<repository>@<digest>``, so the bytes it reports on are the bytes it names.

With ``--release X.Y.Z`` it prints Hegemony's own images at that published
version instead, in the same form. The workflow passes the newest stable release,
so a flaw found after a release opens an alert although ``main`` may already be
free of it, and the next release closes it.

    python scripts/stack_scan_targets.py
    python scripts/stack_scan_targets.py --release 1.1.0
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.image_inventory import collect_references, split_reference

OWN_PREFIX = "ghcr.io/hegemony-sh/hegemony/"
EXCLUDED_SOURCES = frozenset({"docker-compose.temporal-upgrade.yml"})
# Compose accepts both default forms: ${VAR:-default} (unset or empty) and
# ${VAR-default} (unset). Either way the default is what a deployment gets.
_DEFAULT = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}")
_VARIABLE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_]")


def bare(raw: str) -> str:
    """The reference without the YAML decoration ``collect_references`` keeps:
    surrounding quotes and a trailing ``# comment``, cleaned in the order
    :func:`scripts.image_inventory.split_reference` uses."""
    return raw.strip().strip("\"'").split(" #", 1)[0].strip().strip("\"'")


def resolve(raw: str) -> str | None:
    """The reference with each ``${VAR:-default}`` at its default, or None when
    a variable is left that has no default."""
    resolved = _DEFAULT.sub(lambda match: match.group(1), raw)
    if _VARIABLE.search(resolved) or not resolved:
        return None
    return resolved


_VERSION = re.compile(r"^v?[0-9][0-9.]*")


def category(image: str) -> str:
    """A stable slug of the image name and its tag's variant, without the
    version: ``docker:29-dind`` is ``docker-dind``, ``caddy:2.11-alpine`` is
    ``caddy-alpine``, ``keycloak/keycloak:26.8.4`` is ``keycloak-keycloak``."""
    name = image.split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        repository, tag = last.split(":", 1)
        name = name[: len(name) - len(last)] + repository + "-" + _VERSION.sub("", tag)
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def targets(repo_root: Path) -> list[tuple[str, str]]:
    """``(category, image)`` for every image the daily scan covers, sorted."""
    found: dict[str, str] = {}
    for reference in collect_references(repo_root):
        if reference.role != "service" or reference.source.name in EXCLUDED_SOURCES:
            continue
        image = resolve(bare(reference.raw))
        # Checked after resolution, so an own image named only through a
        # variable's default (``${API_IMAGE:-ghcr.io/hegemony-sh/...}``) is
        # still left out.
        if image is None or image.startswith(OWN_PREFIX):
            continue
        found[image] = category(image)
    return sorted((slug, image) for image, slug in found.items())


_STABLE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


def release_targets(repo_root: Path, version: str) -> list[tuple[str, str]]:
    """``(category, image)`` for each of Hegemony's own images the compose files
    run, at the published ``version``, sorted."""
    images = set()
    for reference in collect_references(repo_root):
        raw = bare(reference.raw)
        if reference.role == "service" and raw.startswith(OWN_PREFIX):
            name = re.split(r"[:@]", raw.removeprefix(OWN_PREFIX), maxsplit=1)[0]
            images.add(f"{OWN_PREFIX}{name}:{version}")
    return sorted((category(image), image) for image in images)


def stable_version(value: str) -> str:
    """``value`` when it is a plain ``X.Y.Z``; argparse reports anything else."""
    if not _STABLE.fullmatch(value):
        raise argparse.ArgumentTypeError(f"not a stable version (X.Y.Z): {value!r}")
    return value


def main(argv: Sequence[str] = ()) -> int:
    """Print the scan targets; exit 1 when two images would share a category."""
    parser = argparse.ArgumentParser(description="List the images the stack scan covers.")
    parser.add_argument(
        "--release",
        type=stable_version,
        metavar="X.Y.Z",
        help="list Hegemony's own images at this published version instead",
    )
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parents[1]
    rows = release_targets(repo_root, args.release) if args.release else targets(repo_root)
    slugs = [slug for slug, _ in rows]
    duplicates = sorted({slug for slug in slugs if slugs.count(slug) > 1})
    if duplicates:
        # Two versions of one image would share an alert category and overwrite
        # each other's results; say so rather than scan half of them.
        print(
            f"stack-scan: one category for several images: {', '.join(duplicates)}", file=sys.stderr
        )
        return 1
    for slug, image in rows:
        print(slug, image, split_reference(image)[0])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
