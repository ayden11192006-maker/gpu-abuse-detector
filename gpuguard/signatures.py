"""Load miner indicator lists."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

DEFAULT_PATH = os.path.join(os.path.dirname(__file__), "data", "miners.json")


@dataclass
class Signatures:
    process_names: set[str] = field(default_factory=set)
    cmdline_patterns: list[re.Pattern] = field(default_factory=list)
    pool_ports: set[int] = field(default_factory=set)
    pool_domain_keywords: list[str] = field(default_factory=list)
    sha256: set[str] = field(default_factory=set)
    benign_domain_suffixes: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | None = None) -> "Signatures":
        with open(path or DEFAULT_PATH, encoding="utf-8") as fh:
            raw = json.load(fh)
        return cls(
            process_names={n.lower() for n in raw.get("process_names", [])},
            cmdline_patterns=[re.compile(p, re.I) for p in raw.get("cmdline_patterns", [])],
            pool_ports={int(p) for p in raw.get("pool_ports", [])},
            pool_domain_keywords=[k.lower() for k in raw.get("pool_domain_keywords", [])],
            sha256={h.lower() for h in raw.get("sha256", [])},
            benign_domain_suffixes=[d.lower() for d in raw.get("benign_domain_suffixes", [])],
        )
