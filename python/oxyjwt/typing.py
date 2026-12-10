"""Typing helpers for OxyJWT users."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeAlias

Claims: TypeAlias = Mapping[str, Any]
Headers: TypeAlias = Mapping[str, Any]
