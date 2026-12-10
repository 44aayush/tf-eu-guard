from tf_eu_guard.cli.paths import find_repository_root


def test_find_repository_root_accepts_empty_git_dir(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "infra").mkdir()
    assert find_repository_root(tmp_path / "infra") == tmp_path
