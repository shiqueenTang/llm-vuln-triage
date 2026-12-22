"""Settings for Stockroom."""
import os


class Config:
    SECRET_KEY = "s7ockr00m-flask-session-key-2024"
    DATABASE = os.environ.get("STOCKROOM_DB", "/var/lib/stockroom/stockroom.db")
    REPORT_DIR = "/var/lib/stockroom/reports"
    UPLOAD_DIR = "/var/lib/stockroom/uploads"
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024
    SESSION_COOKIE_SECURE = True


class TestConfig(Config):
    SECRET_KEY = os.environ.get("TEST_SECRET_KEY", "")
    DATABASE = ":memory:"
