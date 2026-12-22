"""API name table: one readable name for the A, W, Ex and native (Nt) forms of the same call."""

import json
import re
from pathlib import Path

HERE = Path(__file__).parent
TABLE = json.loads((HERE / "api_names.json").read_text(encoding="utf-8"))["names"]
LOOKUP = {variant: name for name, variants in TABLE.items() for variant in variants}


def canon(api):
    """Table first. A name that is not listed loses a trailing A or W (RegFooA and RegFooW become RegFoo)."""
    return LOOKUP.get(api) or re.sub(r"(?<=[a-z])[AW]$", "", api)
