"""Portable project-local paths. Independent of username, checkout name and cwd."""
from __future__ import annotations

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT_TOKEN = "${PROJECT_ROOT}/"


def project_path(*parts: str) -> str:
    """Absolute path under this checkout (string for compatibility with old code)."""
    return str(PROJECT_ROOT.joinpath(*parts))


def expand_project_paths(value):
    """Recursively expand ${PROJECT_ROOT}/ in path values inside JSON configs.

    Leaves ${model_provider} alone: the pipeline expands it later.
    """
    if isinstance(value, str):
        if value.startswith(PROJECT_ROOT_TOKEN):
            return project_path(value[len(PROJECT_ROOT_TOKEN):])
        return value
    if isinstance(value, dict):
        return {key: expand_project_paths(val) for key, val in value.items()}
    if isinstance(value, list):
        return [expand_project_paths(item) for item in value]
    return value


def load_project_config(config_file):
    """Load a project JSON config and expand local paths, independent of cwd."""
    path = Path(config_file)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    with path.open(encoding="utf-8") as fh:
        return expand_project_paths(json.load(fh))
