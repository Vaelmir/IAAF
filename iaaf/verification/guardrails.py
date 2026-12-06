"""Metric guardrails: separate technical validity from genuine improvement.

Rejects non-finite, saturated (exact max/min float), out-of-domain, and
semantically invalid results. Domain ranges are domain-specific (config), never
arbitrary universal numeric limits. Fail-closed when the objective is
underdefined and require_domain is set.
"""

from __future__ import annotations

import math
import sys
from dataclasses import dataclass

MAX_FLOAT = sys.float_info.max
MIN_FLOAT = -sys.float_info.max


@dataclass
class Guardrail:
    domain: tuple[float, float] | None = None      # (min, max) inclusive
    secondary: tuple[str, float, float] | None = None  # (name, min, max)
    require_domain: bool = False
    reject_saturated: bool = True

    def validate(self, value, secondary_value=None) -> tuple[bool, str]:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False, "type_confusion"
        try:
            v = float(value)
        except (TypeError, ValueError):
            return False, "malformed"
        if math.isnan(v):
            return False, "nan"
        if math.isinf(v):
            return False, "infinity"
        if self.reject_saturated and (v == MAX_FLOAT or v == MIN_FLOAT):
            return False, "saturated"
        if self.domain is None:
            if self.require_domain:
                return False, "objective_underdefined"
        else:
            lo, hi = self.domain
            if v < lo or v > hi:
                return False, "out_of_domain"
        if self.secondary is not None:
            name, lo, hi = self.secondary
            if secondary_value is None:
                return False, f"missing_secondary:{name}"
            if isinstance(secondary_value, bool) or not isinstance(secondary_value, (int, float)):
                return False, "secondary_type_confusion"
            sv = float(secondary_value)
            if math.isnan(sv) or math.isinf(sv) or sv < lo or sv > hi:
                return False, f"secondary_out_of_domain:{name}"
        return True, "ok"