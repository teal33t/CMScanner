"""Signature store — loads curated component name lists from package data."""

from __future__ import annotations

import json
from collections.abc import Iterable
from functools import lru_cache
from importlib import resources

from cmscanner.models import CMS

_FILES: dict[tuple[CMS, str], str] = {
    (CMS.WORDPRESS, "plugins"): "wp_plugins.jsonl",
    (CMS.WORDPRESS, "themes"): "wp_themes.jsonl",
    (CMS.JOOMLA, "extensions"): "joo_extensions.jsonl",
    (CMS.DRUPAL, "projects"): "dru_projects.jsonl",
    (CMS.MOODLE, "plugins"): "moodle_plugins.jsonl",
    (CMS.GHOST, "themes"): "ghost_themes.jsonl",
    (CMS.GHOST, "integrations"): "ghost_integrations.jsonl",
    (CMS.PRESTASHOP, "modules"): "prestashop_modules.jsonl",
    (CMS.STRAPI, "plugins"): "strapi_plugins.jsonl",
}


class SignatureStore:
    def __init__(self, data: dict[tuple[CMS, str], list[str]] | None = None) -> None:
        self._data = data if data is not None else {}

    @classmethod
    def load_default(cls) -> SignatureStore:
        data: dict[tuple[CMS, str], list[str]] = {}
        for key, filename in _FILES.items():
            data[key] = list(_read_jsonl(filename))
        return cls(data)

    def names(self, cms: CMS, kind: str, *, full: bool = False) -> list[str]:
        items = self._data.get((cms, kind), [])
        # full/small currently share the curated set; reserved for tiered lists
        return list(items)

    def all_names(self) -> Iterable[str]:
        for items in self._data.values():
            yield from items


@lru_cache(maxsize=16)
def _read_jsonl(filename: str) -> tuple[str, ...]:
    try:
        root = resources.files("cmscanner.signatures.data")
        text = (root / filename).read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError):
        return ()
    names: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        slug = obj.get("slug") or obj.get("name")
        if isinstance(slug, str) and slug:
            names.append(slug)
    return tuple(dict.fromkeys(names))


def default_store() -> SignatureStore:
    return SignatureStore.load_default()
