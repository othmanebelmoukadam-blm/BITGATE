"""Code lengths in integer millibits.

Every externally visible event is charged the length of a prefix-free codeword
that identifies it: an Elias-gamma code for the gap (in slots) since the last
emission, plus a uniform code over the current alphabet. Lengths are rounded
UP, so the Kraft sum stays <= 1 and the counting bound in the README holds.
All arithmetic is exact integer arithmetic; no floats decide a charge.
"""

from __future__ import annotations

MILLI = 1000


def ceil_log2_milli(n: int) -> int:
    """Smallest integer m with 2**(m/1000) >= n, computed exactly (n >= 1)."""
    if n < 1:
        raise ValueError("alphabet size must be >= 1")
    if n == 1:
        return 0
    target = n**MILLI
    m = target.bit_length() - 1
    if (1 << m) < target:
        m += 1
    return m


def gamma_bits(gap: int) -> int:
    """Elias-gamma code length of gap+1 for gap >= 0. Always >= 1 bit."""
    if gap < 0:
        raise ValueError("gap must be >= 0")
    n = gap + 1
    return 2 * (n.bit_length() - 1) + 1


def event_cost_milli(alphabet_size: int, gap: int) -> int:
    """Charge for one event chosen among alphabet_size after gap idle slots."""
    return gamma_bits(gap) * MILLI + ceil_log2_milli(alphabet_size)
