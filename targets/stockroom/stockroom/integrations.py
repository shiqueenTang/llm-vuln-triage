"""Supplier link previews and webhooks."""
import requests

PARTNER_WEBHOOK = "https://hooks.partner.example/stockroom"
EXCHANGE_RATES_URL = "https://rates.example/api/latest?base=EUR"


def fetch_preview(url):
    """Fetch a supplier page so staff can preview it."""
    resp = requests.get(url, timeout=5)
    return resp.text[:2000]


def post_webhook(event, token):
    """Notify the partner system about a stock event."""
    return requests.post(
        PARTNER_WEBHOOK,
        json=event,
        headers={"Authorization": "Bearer " + token},
        timeout=5,
        verify=False,
    )


def exchange_rates():
    """Daily exchange rates from a fixed public API."""
    return requests.get(EXCHANGE_RATES_URL, timeout=5).json()


def check_internal_health():
    """Health check of the local metrics sidecar over plain HTTP on localhost."""
    return requests.get("http://127.0.0.1:9100/health", timeout=2).ok
