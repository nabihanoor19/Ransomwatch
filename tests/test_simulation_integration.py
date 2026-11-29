
import sys
import time
from pathlib import Path

import pytest

backend_dir = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(backend_dir))

from security.pipeline import DetectionPipeline
from security.process_simulation import ProcessSimulator


def create_integrated_simulator(sandbox):
    """Initialize the detection pipeline and connect the simulator."""

    pipeline = DetectionPipeline()
    pipeline.initialize_folder(
        folder_id=999,
        folder_path=sandbox,
        deploy_canaries=True,
    )

    # Allow the canary deployment suppression window to expire.
    time.sleep(2.1)

    results = []

    def process_event(event):
        start_time = time.perf_counter()

        result = pipeline.process_event(
            event,
            persist=False,
        )

        processing_time = time.perf_counter() - start_time

        if result and result.get("severity") in ("HIGH", "CRITICAL"):
            print(
                f"\nAlert processing latency: "
                f"{processing_time * 1000:.2f} ms"
            )

        results.append(result)
        return result

    simulator = ProcessSimulator(
        sandbox_root=sandbox,
        folder_id=999,
        event_callback=process_event,
    )

    return pipeline, simulator, results


def test_normal_simulation_reaches_detection_pipeline(tmp_path):
    _, simulator, results = create_integrated_simulator(tmp_path)

    try:
        summary = simulator.run_normal_activity(
            file_count=3,
            modifications_per_file=1,
        )

        assert summary["scenario"] == "normal"
        assert len(results) == 6
        assert all(result is not None for result in results)
        assert not any(
            result["module"] == "rules"
            and result["analysis"]["rules"]["triggered_rules"]
            for result in results
        )
        assert not any(
            result["severity"] in ("HIGH", "CRITICAL")
            for result in results
        )

        assert all(
            result["analysis"]["boundary_valid"] is True
            for result in results
        )

    finally:
        simulator.cleanup()


def test_suspicious_simulation_reaches_detection_pipeline(tmp_path):
    _, simulator, results = create_integrated_simulator(tmp_path)

    try:
        start_time = time.perf_counter()

        summary = simulator.run_suspicious_activity(
            file_count=5,
        )

        end_time = time.perf_counter()
        latency = end_time - start_time

        print(f"\nSuspicious simulation processing time: {latency:.4f} seconds")

        assert summary["scenario"] == "suspicious_bulk_change"
        assert len(summary["renamed_files"]) == 5
        assert len(results) == 15

        # Five bulk renames should trigger the existing rule engine.
        assert any(
            result["module"] == "rules"
            and result["analysis"]["rules"]["triggered_rules"]
            for result in results
        )

        assert all(
            result["analysis"]["boundary_valid"] is True
            for result in results
        )

    finally:
        simulator.cleanup()


def test_canary_access_triggers_detection_pipeline(tmp_path):
    _, simulator, results = create_integrated_simulator(tmp_path)

    try:
        canary_path = (
            tmp_path / ".rw_canary_credentials.txt"
        )

        assert canary_path.exists()

        summary = simulator.simulate_canary_access(canary_path)

        assert summary["scenario"] == "canary_access"
        assert len(results) == 1

        result = results[0]

        assert result["module"] == "canary"
        assert result["severity"] in ("HIGH", "CRITICAL")
        assert result["analysis"]["canary"]["is_canary_triggered"] is True

    finally:
        simulator.cleanup()
