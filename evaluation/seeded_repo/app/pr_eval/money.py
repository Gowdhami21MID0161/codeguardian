from decimal import ROUND_HALF_UP, Decimal


def to_rupees(paise: int) -> Decimal:
    """Convert an amount in paise to rupees, rounded to 2 decimals."""
    return (Decimal(paise) / 100).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
