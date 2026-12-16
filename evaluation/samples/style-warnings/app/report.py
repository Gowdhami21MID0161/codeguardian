import json
import os
import sys


def total(prices: list[float]) -> float:
    count = len(prices)
    return round(sum(prices), 2)


def label(n: int) -> str:
    return f"{n} item" if n == 1 else f"{n} items"
