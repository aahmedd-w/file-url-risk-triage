import pytest

from scanner.config import Config


@pytest.fixture
def config(tmp_path):
    class TestConfig(Config):
        DATABASE_PATH = tmp_path / "test.db"
        QUARANTINE_DIR = tmp_path / "quarantine"
        ONLINE_LOOKUPS = False
        FOLLOW_REDIRECTS = False
    return TestConfig


@pytest.fixture
def service(config):
    from scanner.service import ScanService
    return ScanService(config)


@pytest.fixture
def client(config):
    from app import create_app
    app = create_app(config)
    app.config["TESTING"] = True
    return app.test_client()
