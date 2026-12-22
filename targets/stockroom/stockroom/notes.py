"""User notes with basic HTML."""
from jinja2 import Environment
from lxml.html.clean import Cleaner
from markupsafe import Markup

_cleaner = Cleaner(scripts=True, javascript=True, style=True, forms=False, safe_attrs_only=False)

NOTE_TEMPLATE = Environment(autoescape=True).from_string(
    "<div class='note'>{{ body }}</div><p>{{ links|urlize }}</p>"
)


def clean_note(html):
    """Remove scripts and event handlers from user HTML."""
    return _cleaner.clean_html(html)


def render_note(html, links):
    return NOTE_TEMPLATE.render(body=Markup(clean_note(html)), links=links)


def render_title(title):
    """Note titles are plain text. Markup.escape is applied before wrapping."""
    return Markup("<h2>%s</h2>") % Markup.escape(title)
