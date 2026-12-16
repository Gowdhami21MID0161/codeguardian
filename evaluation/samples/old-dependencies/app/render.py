from jinja2 import Environment, select_autoescape


def render_greeting(name: str) -> str:
    env = Environment(autoescape=select_autoescape())
    return env.from_string("Hello {{ name }}!").render(name=name)
