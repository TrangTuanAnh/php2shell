"""Access bundled files in wheels and their source-tree counterparts."""

from __future__ import annotations

from importlib.abc import Traversable
from importlib.resources import files
from pathlib import Path
from typing import Iterable


def package_data_file(
    package_parts: Iterable[str],
    source_parts: Iterable[str],
) -> Traversable:
    resource = files("php2shell").joinpath("data", *package_parts)
    if resource.is_file():
        return resource

    repository_root = Path(__file__).resolve().parents[3]
    source_file = repository_root.joinpath(*source_parts)
    return source_file if source_file.is_file() else resource
