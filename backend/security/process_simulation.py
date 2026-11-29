
"""
Safe filesystem activity simulator for RansomWatch (Member D).

All generated activity is restricted to an explicitly configured sandbox.
The simulator never encrypts real files and never overwrites existing files.

Supported scenarios:
- Normal file creation and modification
- Suspicious bulk file creation, modification and renaming
- Canary file access simulation
- Simulated process information and event logging
"""

from __future__ import annotations

import os
import platform
import random
import socket
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union


@dataclass(frozen=True)
class SimulatedProcessInfo:
    """Metadata describing the simulated process."""

    process_id: int
    process_name: str
    scenario: str
    started_at: str
    host_name: str
    platform: str


class ProcessSimulator:
    """
    Generate benign and suspicious-looking file activity in a disposable
    sandbox directory.

    An optional callback can forward generated events to the detection
    pipeline.

    Cleanup removes only files created by this simulator. It does not
    remove the sandbox directory, canary files, or unrelated user files.
    """

    def __init__(
        self,
        sandbox_root: Union[str, Path],
        folder_id: int = 0,
        event_callback: Optional[Callable[[Dict[str, Any]], Any]] = None,
        process_name: str = "ransomwatch-simulator",
        create_sandbox: bool = True,
        random_seed: Optional[int] = 42,
    ) -> None:

        raw = str(sandbox_root)

        if not raw or "\x00" in raw:
            raise ValueError("A valid sandbox directory is required")

        candidate = Path(raw).expanduser().resolve()

        if create_sandbox:
            candidate.mkdir(parents=True, exist_ok=True)

        if not candidate.exists() or not candidate.is_dir():
            raise NotADirectoryError(
                "Sandbox directory does not exist or is not a directory"
            )

        self.sandbox_root = candidate.resolve()
        self.folder_id = int(folder_id)
        self.event_callback = event_callback
        self.process_name = str(process_name)[:80]

        self._random = random.Random(random_seed)
        self._lock = threading.RLock()
        self._created_paths: set[Path] = set()
        self._events: List[Dict[str, Any]] = []

        started_at = datetime.now(timezone.utc).isoformat()

        self.process_info = SimulatedProcessInfo(
            process_id=os.getpid(),
            process_name=self.process_name,
            scenario="not_started",
            started_at=started_at,
            host_name=socket.gethostname(),
            platform=platform.system(),
        )

    def _is_within_sandbox(self, target: Union[str, Path]) -> bool:
        """Check that a target remains inside the configured sandbox."""

        try:
            root = self.sandbox_root.resolve()
            candidate = Path(target)

            # Resolve the parent even when the target file does not exist.
            resolved = candidate.parent.resolve() / candidate.name

            if resolved == root:
                return False

            return os.path.commonpath(
                [str(root), str(resolved)]
            ) == str(root)

        except (OSError, ValueError):
            return False

    def _validate_target(self, path: Union[str, Path]) -> Path:
        """Validate a file path before performing filesystem operations."""

        target = Path(path)

        if not target.is_absolute():
            target = self.sandbox_root / target

        parent = target.parent.resolve()
        resolved = parent / target.name

        if not self._is_within_sandbox(resolved):
            raise ValueError(
                "Simulator refused a path outside its sandbox"
            )

        if resolved.exists() and resolved.is_symlink():
            raise ValueError("Simulator refuses to operate on symlinks")

        if resolved == self.sandbox_root:
            raise ValueError(
                "Simulator requires a file path inside the sandbox"
            )

        return resolved

    def _set_scenario(self, scenario: str) -> None:
        """Update the current simulated process scenario."""

        self.process_info = SimulatedProcessInfo(
            process_id=self.process_info.process_id,
            process_name=self.process_info.process_name,
            scenario=scenario,
            started_at=self.process_info.started_at,
            host_name=self.process_info.host_name,
            platform=self.process_info.platform,
        )

    def _emit(
        self,
        event_type: str,
        path: Path,
        dest_path: Optional[Path] = None,
        scenario: str = "custom",
    ) -> Dict[str, Any]:
        """Record and optionally forward a normalized filesystem event."""

        path = self._validate_target(path)

        if dest_path is not None:
            dest_path = self._validate_target(dest_path)

        event = {
            "folder_id": self.folder_id,
            "sandbox_root": str(self.sandbox_root),
            "event_type": event_type,
            "file_name": path.relative_to(
                self.sandbox_root
            ).as_posix(),
            "file_path": str(path),
            "dest_name": (
                dest_path.relative_to(
                    self.sandbox_root
                ).as_posix()
                if dest_path else None
            ),
            "dest_path": str(dest_path) if dest_path else None,
            "boundary_valid": True,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "simulated": True,
            "simulator_process": asdict(self.process_info),
            "scenario": scenario,
        }

        with self._lock:
            self._events.append(event)

        if self.event_callback is not None:
            self.event_callback(event)

        return event

    def _write_file(
        self,
        name: str,
        content: bytes,
        scenario: str,
    ) -> Path:
        """Create a new disposable file without overwriting existing data."""

        path = self._validate_target(name)
        path.parent.mkdir(parents=True, exist_ok=True)

        if path.exists():
            raise FileExistsError(
                "Refusing to overwrite an existing sandbox file"
            )

        path.write_bytes(content)

        with self._lock:
            self._created_paths.add(path)

        self._emit("file_created", path, scenario=scenario)

        return path

    def run_normal_activity(
        self,
        file_count: int = 3,
        modifications_per_file: int = 1,
    ) -> Dict[str, Any]:
        """
        Simulate normal user activity.

        Creates harmless text files and performs a small number of
        sequential modifications.
        """

        if not 1 <= int(file_count) <= 100:
            raise ValueError("file_count must be between 1 and 100")

        if not 0 <= int(modifications_per_file) <= 5:
            raise ValueError(
                "modifications_per_file must be between 0 and 5"
            )

        self._set_scenario("normal")

        start = time.perf_counter()
        created = []

        for index in range(int(file_count)):
            name = (
                f"normal_{uuid.uuid4().hex[:8]}_{index}.txt"
            )

            content = (
                f"RansomWatch benign simulation fixture {index}\n"
                "Harmless synthetic text for functional testing.\n"
            ).encode("utf-8")

            path = self._write_file(
                name,
                content,
                "normal",
            )

            created.append(str(path))

            for revision in range(int(modifications_per_file)):
                with path.open("ab") as handle:
                    handle.write(
                        f"Normal update {revision}\n".encode("utf-8")
                    )

                self._emit(
                    "file_modified",
                    path,
                    scenario="normal",
                )

        return {
            "scenario": "normal",
            "process": asdict(self.process_info),
            "files_created": created,
            "events_generated": len(self._events),
            "duration_ms": round(
                (time.perf_counter() - start) * 1000,
                3,
            ),
        }

    def run_suspicious_activity(
        self,
        file_count: int = 6,
        rename_extension: str = ".locked",
    ) -> Dict[str, Any]:
        """
        Simulate suspicious bulk file activity.

        Files are created, modified with a harmless marker, and renamed
        with a suspicious extension. No encryption is performed.
        """

        if not 4 <= int(file_count) <= 100:
            raise ValueError("file_count must be between 4 and 100")

        if (
            not isinstance(rename_extension, str)
            or not rename_extension.startswith(".")
        ):
            raise ValueError(
                "rename_extension must begin with a dot"
            )

        if (
            len(rename_extension) > 20
            or any(
                char in rename_extension
                for char in r'\/:*?"<>|'
            )
        ):
            raise ValueError("Invalid rename extension")

        self._set_scenario("suspicious_bulk_change")

        start = time.perf_counter()
        renamed = []

        for index in range(int(file_count)):
            name = (
                f"bulk_{uuid.uuid4().hex[:8]}_{index}.txt"
            )

            path = self._write_file(
                name,
                (
                    f"Disposable document fixture {index}\n" * 8
                ).encode("utf-8"),
                "suspicious_bulk_change",
            )

            # Harmless marker modification, not encryption.
            path.write_bytes(
                b"SIMULATED_CHANGE_MARKER\n" * 64
            )

            self._emit(
                "file_modified",
                path,
                scenario="suspicious_bulk_change",
            )

            destination = self._validate_target(
                path.with_name(path.name + rename_extension)
            )

            if destination.exists():
                raise FileExistsError(
                    "Refusing to overwrite a simulator destination"
                )

            path.rename(destination)

            with self._lock:
                self._created_paths.discard(path)
                self._created_paths.add(destination)

            self._emit(
                "file_renamed",
                path,
                dest_path=destination,
                scenario="suspicious_bulk_change",
            )

            renamed.append(str(destination))

        return {
            "scenario": "suspicious_bulk_change",
            "process": asdict(self.process_info),
            "renamed_files": renamed,
            "events_generated": len(self._events),
            "duration_ms": round(
                (time.perf_counter() - start) * 1000,
                3,
            ),
        }

    def simulate_canary_access(
        self,
        canary_path: Union[str, Path],
    ) -> Dict[str, Any]:
        """
        Simulate access to an existing canary file.

        Reads a maximum of 4096 bytes and emits a synthetic event.
        The canary file is not modified or deleted.
        """

        path = self._validate_target(canary_path)

        if not path.exists() or not path.is_file():
            raise FileNotFoundError(
                "Canary file does not exist inside the sandbox"
            )

        self._set_scenario("canary_access")

        with path.open("rb") as handle:
            handle.read(4096)

        event = self._emit(
            "file_modified",
            path,
            scenario="canary_access",
        )

        return {
            "scenario": "canary_access",
            "process": asdict(self.process_info),
            "event": event,
            "canary_file": path.name,
        }

    def get_events(self) -> List[Dict[str, Any]]:
        """Return a copy of the generated event log."""

        with self._lock:
            return [dict(event) for event in self._events]

    def get_process_info(self) -> Dict[str, Any]:
        """Return simulated process metadata."""

        return asdict(self.process_info)

    def export_process_log(self) -> Dict[str, Any]:
        """Return a JSON-serializable process and event log."""

        return {
            "process": self.get_process_info(),
            "event_count": len(self._events),
            "events": self.get_events(),
        }

    def cleanup(self) -> Dict[str, Any]:
        """
        Remove only files created by this simulator.

        Existing files, canaries and the sandbox directory are preserved.
        """

        removed = []
        failures = []

        with self._lock:
            paths = sorted(
                self._created_paths,
                key=lambda item: len(item.parts),
                reverse=True,
            )

        for path in paths:
            try:
                safe = self._validate_target(path)

                if safe.is_file() and not safe.is_symlink():
                    safe.unlink()
                    removed.append(str(safe))

            except FileNotFoundError:
                pass

            except (OSError, ValueError) as exc:
                failures.append(
                    f"{path.name}: {type(exc).__name__}"
                )

        with self._lock:
            self._created_paths.difference_update(
                Path(item) for item in removed
            )

        return {
            "removed_count": len(removed),
            "removed_files": removed,
            "failures": failures,
        }


def simulate_normal_activity(
    sandbox_root: Union[str, Path],
    **kwargs: Any,
) -> Dict[str, Any]:
    """Convenience function for a normal activity demonstration."""

    allowed = {
        "folder_id",
        "event_callback",
        "process_name",
        "create_sandbox",
        "random_seed",
    }

    simulator = ProcessSimulator(
        sandbox_root,
        **{
            key: value
            for key, value in kwargs.items()
            if key in allowed
        },
    )

    try:
        return simulator.run_normal_activity(
            file_count=kwargs.get("file_count", 3),
            modifications_per_file=kwargs.get(
                "modifications_per_file", 1
            ),
        )
    finally:
        simulator.cleanup()


def simulate_suspicious_activity(
    sandbox_root: Union[str, Path],
    **kwargs: Any,
) -> Dict[str, Any]:
    """Convenience function for a suspicious activity demonstration."""

    allowed = {
        "folder_id",
        "event_callback",
        "process_name",
        "create_sandbox",
        "random_seed",
    }

    simulator = ProcessSimulator(
        sandbox_root,
        **{
            key: value
            for key, value in kwargs.items()
            if key in allowed
        },
    )

    try:
        return simulator.run_suspicious_activity(
            file_count=kwargs.get("file_count", 6),
            rename_extension=kwargs.get(
                "rename_extension", ".locked"
            ),
        )
    finally:
        simulator.cleanup()
