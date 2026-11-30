#!/usr/bin/env python3
"""Run `datamodel-code-generator` with a **total, explicit input order** (lead item 114).

`scripts/codegen.py` hands the generator a staged *directory*, and the pinned generator
(`datamodel-code-generator==0.53.0`) walks it with

    sorted(path.rglob("*"), key=lambda p: p.name)          # parser/base.py:1108

i.e. it sorts by **basename only**, so two inputs with the same basename compare equal and keep the
filesystem's `rglob` order. `contracts/**` has exactly one such pair
(`capabilities/{service,tls}/fingerprint.v2.schema.json`), and the generator names duplicate models
with a run-wide counter (`reference.py:_get_unique_name`), so that tie decides the numbers in the
generated modules - the same tree then produced `Target291/292` on one machine and `Target281/282` on
another, and `codegen-check` reported drift on a correct tree.

This runner replaces the ordering with the full relative path (a total order: every path is unique)
and refuses to generate when two staged paths would compare equal. It is the same CLI, run in the same
interpreter, with only that walk replaced, so the output has to be regenerated once and is then
identical on any filesystem.

`scripts/codegen.py` starts it with the same arguments it used to pass to `python -m
datamodel_code_generator`, and adds this directory to `PYTHONPATH` so the helpers below are importable.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from codegen import assert_total_order, order_key
from datamodel_code_generator.__main__ import main
from datamodel_code_generator.parser import base


def iter_source_ordered(parser: Any) -> Iterator[Any]:
    """`Parser.iter_source` with the directory walk ordered by the full relative path."""
    source = getattr(parser, "source", None)
    if isinstance(source, Path) and source.is_dir():
        files = [path for path in source.rglob("*") if path.is_file()]
        assert_total_order(files, source)
        for path in sorted(files, key=lambda item: order_key(item, source)):
            yield base.Source.from_path(path, parser.base_path, parser.encoding)
        return
    yield from _ORIGINAL_ITER_SOURCE(parser)


_ORIGINAL_ITER_SOURCE = base.Parser.iter_source.fget
assert _ORIGINAL_ITER_SOURCE is not None  # a property without a getter cannot be a walk
base.Parser.iter_source = property(iter_source_ordered)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
