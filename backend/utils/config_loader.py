"""
ConfigLoader - Đọc và quản lý cấu hình từ file config.yaml và rules.yaml
"""

import os
import yaml
from typing import Any, Dict, List, Optional


class ConfigLoader:
    """Singleton class để load và truy xuất cấu hình."""

    _instance: Optional["ConfigLoader"] = None
    _config: Dict[str, Any] = {}
    _rules: List[Dict[str, Any]] = []

    def __new__(cls, config_path: str = "config.yaml"):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._load_config(config_path)
        return cls._instance

    def _load_config(self, config_path: str) -> None:
        """Load config.yaml"""
        if not os.path.exists(config_path):
            raise FileNotFoundError(f"Config file not found: {config_path}")

        with open(config_path, "r", encoding="utf-8") as f:
            self._config = yaml.safe_load(f) or {}

    def load_rules(self, rules_path: str = "rules.yaml") -> List[Dict[str, Any]]:
        """Load rules.yaml và trả về danh sách rules."""
        if not os.path.exists(rules_path):
            print(f"[!] Rules file not found: {rules_path}, using empty rules.")
            self._rules = []
            return self._rules

        with open(rules_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
            self._rules = data.get("rules", [])

        # Chỉ lấy các rules enabled
        self._rules = [r for r in self._rules if r.get("enabled", True)]
        return self._rules

    def get(self, key_path: str, default: Any = None) -> Any:
        """
        Truy xuất config theo dot-notation.
        Ví dụ: config.get("capture.interface") -> config["capture"]["interface"]
        """
        keys = key_path.split(".")
        value = self._config
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
            else:
                return default
            if value is None:
                return default
        return value

    @property
    def config(self) -> Dict[str, Any]:
        return self._config

    @property
    def rules(self) -> List[Dict[str, Any]]:
        return self._rules

    @classmethod
    def reset(cls):
        """Reset singleton instance (dùng cho testing)."""
        cls._instance = None
        cls._config = {}
        cls._rules = []
