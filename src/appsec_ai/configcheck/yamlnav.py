"""Load YAML while keeping line numbers, so findings point at the right place."""

from __future__ import annotations

from typing import Any

import yaml


def load_all_with_nodes(text: str) -> list[tuple[Any, yaml.Node]]:
    """Return (python value, node tree) for every non-empty document."""
    docs = []
    for node in yaml.compose_all(text, Loader=yaml.SafeLoader):
        if node is None:
            continue
        loader = yaml.SafeLoader("")
        docs.append((loader.construct_document(node), node))
    return docs


def line_at(node: yaml.Node, path: list[str | int]) -> int:
    """1-based line of the deepest node reachable along path.

    For the last mapping key we return the key's line, which is where a
    reader expects the pointer to land.
    """
    current = node
    for depth, key in enumerate(path):
        last = depth == len(path) - 1
        nxt = None
        if isinstance(current, yaml.MappingNode):
            for k, v in current.value:
                if k.value == key:
                    nxt = k if last else v
                    break
        elif isinstance(current, yaml.SequenceNode) and isinstance(key, int) and key < len(current.value):
            nxt = current.value[key]
        if nxt is None:
            break
        current = nxt
    return current.start_mark.line + 1
