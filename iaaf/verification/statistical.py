"""Statistical acceptance: directional gain, 3-seed paired, eps0 vs delta_min.

Noisy acceptance:  G > max(sigma_base, delta_min)
Deterministic:     exact re-run match AND G >= delta_min
epsilon0 (zero-variance fallback) and delta_min (minimum meaningful
improvement) are distinct and not interchangeable.
"""

from __future__ import annotations

from typing import List, Sequence


def direction_sign(direction: str) -> int:
    if direction == "higher":
        return 1
    if direction == "lower":
        return -1
    raise ValueError("direction must be 'higher' or 'lower'")


def sample_std(xs: Sequence[float]) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mean = sum(xs) / n
    var = sum((x - mean) ** 2 for x in xs) / (n - 1)
    return var ** 0.5


def g_directional(cand_mean: float, base_mean: float, direction: str) -> float:
    """Directional improvement G = d * (mean_cand - mean_base)."""
    return direction_sign(direction) * (cand_mean - base_mean)


def accept_noisy(cand_runs: Sequence[float], base_runs: Sequence[float],
                 direction: str, delta_min: float, epsilon0: float) -> dict:
    base_mean = sum(base_runs) / len(base_runs)
    cand_mean = sum(cand_runs) / len(cand_runs)
    sigma_base = sample_std(base_runs)
    g = g_directional(cand_mean, base_mean, direction)
    floor = max(epsilon0, delta_min) if sigma_base == 0 else max(sigma_base, delta_min)
    return {
        "accept": g > floor,
        "G": g, "sigma_base": sigma_base, "floor": floor,
        "base_mean": base_mean, "cand_mean": cand_mean,
        "basis": "epsilon0" if sigma_base == 0 else "sigma_base",
    }


def accept_deterministic(cand_runs: Sequence[float], base: float, direction: str,
                         delta_min: float) -> dict:
    """Deterministic: candidate re-runs are identical AND G >= delta_min."""
    exact = len(set(cand_runs)) == 1
    cand = cand_runs[0]
    g = g_directional(cand, base, direction)
    return {
        "accept": exact and (g >= delta_min),
        "G": g, "exact_match": exact,
    }