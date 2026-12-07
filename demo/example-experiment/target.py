"""Demo target: a simple function whose metric can be measured deterministically."""
MULTIPLIER = 7


def metric():
    """Return a deterministic metric value."""
    return 42.0 * MULTIPLIER / 7.0  # = 42.0


def helper(x):
    """A helper used by the target."""
    return x + 1
