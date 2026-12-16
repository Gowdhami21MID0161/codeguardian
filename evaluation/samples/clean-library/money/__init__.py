"""Money helpers: amounts are integers in the smallest unit (paise), never floats."""

from decimal import ROUND_HALF_UP, Decimal

__all__ = ["format_inr", "split_evenly", "to_rupees"]


def to_rupees(paise: int) -> Decimal:
    if paise < 0:
        raise ValueError("amount must not be negative")
    return (Decimal(paise) / 100).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def format_inr(paise: int) -> str:
    return f"₹{to_rupees(paise):,}"


def split_evenly(paise: int, people: int) -> list[int]:
    if people <= 0:
        raise ValueError("people must be positive")
    share, rest = divmod(paise, people)
    return [share + (1 if i < rest else 0) for i in range(people)]
