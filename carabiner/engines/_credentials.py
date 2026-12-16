"""What a credential looks like by name, and what a stand-in value looks like.

One copy for every engine that judges a key=value pair -- dotenv files,
Dockerfile ARG/ENV, Kubernetes env and pipeline literals -- so a word added
here applies to all of them, instead of four lists drifting apart.
"""

from __future__ import annotations

import re

# Matched as whole tokens of the key, never as substrings: "AUTH" inside
# LINEAR_CMS_STATUS_WAITING_ON_AUTHOR made a Linear workflow UUID look like a
# credential, and "AUTHOR" contains "AUTH" in a Dockerfile just the same.
SECRET_TOKENS = frozenset({"SECRET", "TOKEN", "PASSWORD", "PASSWD", "PWD", "APIKEY",
                           "CREDENTIAL", "CREDENTIALS", "PRIVATEKEY"})
# Words that name a credential only together: API_KEY yes, SORT_KEY no.
SECRET_PAIRS = (("API", "KEY"), ("ACCESS", "KEY"), ("PRIVATE", "KEY"))

# Values that exist to be replaced -- strapi ships JWT_SECRET=tobemodified --
# and values that are a reference rather than a literal: ${VAR}, $(command),
# {{ template }}, Jenkins' credentials('id').
PLACEHOLDERS = ("change", "your", "xxx", "todo", "replace", "placeholder",
                "example", "dummy", "tobemodified", "insert", "<", "...",
                "${", "$(", "{{", "credentials(")


def secret_name(key: str) -> bool:
    """Does this key name a credential?"""
    tokens = [t for t in re.split(r"[^A-Za-z0-9]+", key.upper()) if t]
    return (any(t in SECRET_TOKENS for t in tokens)
            or any(a in tokens and b in tokens for a, b in SECRET_PAIRS))


def placeholder(value: str) -> bool:
    """Is this value a stand-in or a reference rather than a credential?"""
    low = value.lower()
    return any(p in low for p in PLACEHOLDERS)
