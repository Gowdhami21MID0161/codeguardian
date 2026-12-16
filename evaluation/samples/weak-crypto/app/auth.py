import hashlib
import random
import string

import requests


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def reset_token() -> str:
    return "".join(random.choice(string.ascii_letters) for _ in range(16))


def fetch_profile(url: str) -> dict:
    return requests.get(url, verify=False, timeout=5).json()
