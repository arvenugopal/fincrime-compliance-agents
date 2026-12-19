"""Shared pytest fixtures for fincrime-compliance-agents."""

from __future__ import annotations

from pathlib import Path

import pytest

from fincrime.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def settings(tmp_path: Path, repo_root: Path) -> Settings:
    return Settings.from_env(repo_root=repo_root, state_dir=tmp_path / ".fincrime", mode="local")
