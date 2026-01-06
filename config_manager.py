"""
Configuration Manager Module
============================
Handles loading, saving, and managing program configurations.
"""

import json
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime


class ConfigManager:
    """Manages program configurations for AuditRecon."""

    def __init__(self, config_dir: Path):
        self.config_dir = Path(config_dir)
        self.config_dir.mkdir(parents=True, exist_ok=True)

    def save_config(self, program_name: str, config: Dict) -> Path:
        """Save configuration to JSON file."""
        config_path = self.config_dir / f"{program_name}.json"

        # Add metadata
        config["_meta"] = {
            "version": "1.0",
            "last_modified": datetime.now().isoformat()
        }

        with open(config_path, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2, default=str)

        return config_path

    def load_config(self, program_name: str) -> Optional[Dict]:
        """Load configuration from JSON file."""
        config_path = self.config_dir / f"{program_name}.json"

        if not config_path.exists():
            return None

        with open(config_path, 'r', encoding='utf-8') as f:
            return json.load(f)

    def list_configs(self) -> List[str]:
        """List all available program configurations."""
        configs = []
        for f in self.config_dir.glob("*.json"):
            configs.append(f.stem)
        return sorted(configs)

    def delete_config(self, program_name: str) -> bool:
        """Delete a program configuration."""
        config_path = self.config_dir / f"{program_name}.json"

        if config_path.exists():
            config_path.unlink()
            return True
        return False

    def update_config(self, program_name: str, updates: Dict) -> Optional[Dict]:
        """Update specific fields in a configuration."""
        config = self.load_config(program_name)
        if not config:
            return None

        # Deep merge updates
        self._deep_merge(config, updates)

        self.save_config(program_name, config)
        return config

    def _deep_merge(self, base: Dict, updates: Dict):
        """Recursively merge updates into base dict."""
        for key, value in updates.items():
            if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                self._deep_merge(base[key], value)
            else:
                base[key] = value

    def validate_config(self, config: Dict) -> List[str]:
        """Validate configuration and return list of issues."""
        issues = []

        required_fields = ["name", "source_path"]
        for field in required_fields:
            if not config.get(field):
                issues.append(f"Missing required field: {field}")

        if config.get("source_path"):
            source_path = Path(config["source_path"])
            if not source_path.exists():
                issues.append(f"Source path does not exist: {source_path}")

        if config.get("audits_path"):
            audits_path = Path(config["audits_path"])
            if not audits_path.exists():
                issues.append(f"Audits path does not exist: {audits_path}")

        return issues

    def export_config(self, program_name: str, output_path: Path) -> bool:
        """Export configuration to a specific path."""
        config = self.load_config(program_name)
        if not config:
            return False

        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2, default=str)

        return True

    def import_config(self, config_path: Path, program_name: str = None) -> Optional[str]:
        """Import configuration from a file."""
        if not config_path.exists():
            return None

        with open(config_path, 'r', encoding='utf-8') as f:
            config = json.load(f)

        # Use provided name or extract from config
        name = program_name or config.get("name", config_path.stem)
        config["name"] = name

        self.save_config(name, config)
        return name
