def full_name(first: str, last: str) -> str:
    """Join a first and last name, trimming spaces."""
    if not first.strip() or not last.strip():
        raise ValueError("first and last name are required")
    return f"{first.strip()} {last.strip()}"
