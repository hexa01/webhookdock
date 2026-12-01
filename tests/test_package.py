import webhookdock


def test_version_matches_project_metadata() -> None:
    assert webhookdock.__version__ == "0.1.0"
