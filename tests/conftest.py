import os
import warnings

import pytest

from analyzer.analysis import analyze_file
from tools.make_samples import generate_all

warnings.filterwarnings("ignore", message=".*httpx.*", category=DeprecationWarning)


@pytest.fixture(scope="session")
def samples(tmp_path_factory):
    """Generate the sample captures once per test run into a temp dir."""
    return generate_all(tmp_path_factory.mktemp("samples"))


@pytest.fixture(scope="session")
def reports(samples):
    """Analyze every sample once; tests read from this dict."""
    return {name: analyze_file(path) for name, path in samples.items()}


def rules_in(report):
    return {f["rule"] for f in report["findings"]}


# ---------------------------------------------------------------------------- API fixtures
@pytest.fixture
def settings(tmp_path):
    """Test settings. Uses real PostgreSQL when TA_TEST_DATABASE_URL is set, else SQLite."""
    from app.config import Settings

    url = os.environ.get("TA_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test.db'}"
    return Settings(
        _env_file=None,
        database_url=url,
        upload_dir=tmp_path / "uploads",
        cookie_secure=False,          # the test client talks plain http
        busy_wait_seconds=0.2,
    )


@pytest.fixture
def make_client(settings):
    """Factory so a test can override settings. Cleans the database afterwards."""
    from fastapi.testclient import TestClient

    from app.db import Base
    from app.main import create_app

    opened = []

    def factory(**overrides):
        app = create_app(settings.model_copy(update=overrides))
        client = TestClient(app)
        client.__enter__()
        opened.append((app, client))
        return client

    yield factory
    for app, client in opened:
        Base.metadata.drop_all(app.state.engine)
        client.__exit__(None, None, None)


@pytest.fixture
def client(make_client):
    return make_client()


@pytest.fixture
def other_client(client):
    """A second browser: same server, separate cookie jar."""
    from fastapi.testclient import TestClient

    return TestClient(client.app)


@pytest.fixture
def upload(samples):
    def do(client, sample="port_scan.pcap", filename=None):
        with open(samples[sample], "rb") as f:
            return client.post("/api/analyses", files={"file": (filename or sample, f)})
    return do
