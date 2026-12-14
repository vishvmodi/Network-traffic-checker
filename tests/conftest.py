import pytest

from analyzer.analysis import analyze_file
from tools.make_samples import generate_all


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
