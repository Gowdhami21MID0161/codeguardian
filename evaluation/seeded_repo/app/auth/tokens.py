"""Session and password helpers."""

import base64
import hashlib
import pickle
import random

import yaml


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def load_session(cookie_value):
    raw = base64.b64decode(cookie_value)
    return pickle.loads(raw)


def load_settings(text):
    return yaml.load(text)


def make_reset_token():
    return str(random.randint(100000, 999999))
