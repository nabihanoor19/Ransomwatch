
import pytest

from backend.security.process_simulation import ProcessSimulator


def test_normal_activity(tmp_path):
    simulator = ProcessSimulator(tmp_path)

    result = simulator.run_normal_activity(
        file_count=3,
        modifications_per_file=1,
    )

    assert result["scenario"] == "normal"
    assert len(result["files_created"]) == 3
    assert result["events_generated"] == 6


def test_suspicious_activity(tmp_path):
    simulator = ProcessSimulator(tmp_path)

    result = simulator.run_suspicious_activity(file_count=5)

    assert result["scenario"] == "suspicious_bulk_change"
    assert len(result["renamed_files"]) == 5

    for file_path in result["renamed_files"]:
        assert file_path.endswith(".locked")
        assert (tmp_path / file_path.split("\\")[-1]).exists()


def test_canary_access(tmp_path):
    canary = tmp_path / ".rw_canary_credentials.txt"
    canary.write_text("Test canary data")

    simulator = ProcessSimulator(tmp_path)
    result = simulator.simulate_canary_access(canary)

    assert result["scenario"] == "canary_access"
    assert canary.read_text() == "Test canary data"


def test_process_information(tmp_path):
    simulator = ProcessSimulator(tmp_path)

    info = simulator.get_process_info()

    assert info["process_name"] == "ransomwatch-simulator"
    assert info["process_id"] > 0


def test_rejects_outside_path(tmp_path):
    simulator = ProcessSimulator(tmp_path)

    outside = tmp_path.parent / "outside.txt"

    with pytest.raises(ValueError):
        simulator._validate_target(outside)


def test_does_not_overwrite_existing_file(tmp_path):
    existing = tmp_path / "existing.txt"
    existing.write_text("Original content")

    simulator = ProcessSimulator(tmp_path)

    with pytest.raises(FileExistsError):
        simulator._write_file(
            "existing.txt",
            b"Replacement content",
            "normal",
        )

    assert existing.read_text() == "Original content"


def test_cleanup_preserves_unrelated_files(tmp_path):
    unrelated = tmp_path / "keep.txt"
    unrelated.write_text("Do not delete")

    simulator = ProcessSimulator(tmp_path)
    simulator.run_normal_activity(file_count=2)

    result = simulator.cleanup()

    assert result["removed_count"] == 2
    assert unrelated.exists()
    assert unrelated.read_text() == "Do not delete"


def test_invalid_file_count(tmp_path):
    simulator = ProcessSimulator(tmp_path)

    with pytest.raises(ValueError):
        simulator.run_normal_activity(file_count=0)

    with pytest.raises(ValueError):
        simulator.run_suspicious_activity(file_count=2)
