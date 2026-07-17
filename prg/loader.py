"""Loads and validates the findings YAML file into an Engagement object."""

from __future__ import annotations

import yaml

from .models import Engagement


def load_engagement(path: str) -> Engagement:
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)

    if not isinstance(data, dict):
        raise ValueError(
            f"Arquivo YAML '{path}' inválido: esperado um mapeamento no "
            "nível raiz com as chaves 'engagement' e 'findings'."
        )

    return Engagement.from_dict(data)
