import base64
import pickle

import yaml


def load_session(cookie: str) -> dict:
    return pickle.loads(base64.b64decode(cookie))


def load_settings(text: str) -> dict:
    return yaml.load(text, Loader=yaml.Loader)


def calculate(expression: str) -> float:
    return eval(expression)
