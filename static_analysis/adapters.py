"""Independent executable adapters for baseline analyzers."""
from pathlib import Path
from .baseline import _run_one, _version
import shutil


class SlitherAdapter:
    name = "slither"
    executable = "slither"

    def available(self) -> bool:
        return shutil.which(self.executable) is not None

    def version(self) -> str | None:
        return _version(self.executable, ["--version"]) if self.available() else None

    def analyze(self, path: Path, contract_id: str, version: str | None, timeout: int) -> dict:
        return _run_one(self.name, self.executable, [str(path), "--json", "-"], path, contract_id, version, timeout)


class SmartCheckAdapter:
    name = "smartcheck"
    executable = "smartcheck"

    def available(self) -> bool:
        return shutil.which(self.executable) is not None

    def version(self) -> str | None:
        return _version(self.executable, ["--version"]) if self.available() else None

    def analyze(self, path: Path, contract_id: str, version: str | None, timeout: int) -> dict:
        return _run_one(self.name, self.executable, ["-p", str(path)], path, contract_id, version, timeout)
