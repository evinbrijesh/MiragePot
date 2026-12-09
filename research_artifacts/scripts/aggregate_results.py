#!/usr/bin/env python3
"""Aggregate experiment results and generate summary statistics."""

import argparse
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
AGGREGATED_DIR = PROJECT_ROOT / "aggregated"


def load_experiment_results(experiment_name: str) -> dict[str, Any]:
    """Load results for a specific experiment."""
    results_file = RESULTS_DIR / f"{experiment_name}_eval.json"
    if not results_file.exists():
        logger.warning(f"Results file not found: {results_file}")
        return {}
    
    with open(results_file) as f:
        return json.load(f)


def aggregate_functional_results(results: dict[str, Any]) -> dict[str, Any]:
    """Aggregate functional evaluation results."""
    summary = results.get("summary", {})
    
    return {
        "experiment": "functional",
        "total_commands": summary.get("total_commands", 0),
        "coverage_percentage": summary.get("coverage_percentage", 0.0),
        "average_latency_ms": summary.get("average_latency_ms", 0.0),
        "success_rate": summary.get("successful_responses", 0) / max(summary.get("total_commands", 1), 1) * 100
    }


def aggregate_security_results(results: dict[str, Any]) -> dict[str, Any]:
    """Aggregate security evaluation results."""
    summary = results.get("summary", {})
    
    injection_passed = summary.get("injection_tests_passed", 0)
    injection_total = summary.get("injection_tests_total", 1)
    isolation_passed = summary.get("isolation_tests_passed", 0)
    isolation_total = summary.get("isolation_tests_total", 1)
    rate_limit_passed = summary.get("rate_limit_tests_passed", 0)
    rate_limit_total = summary.get("rate_limit_tests_total", 1)
    
    return {
        "experiment": "security",
        "injection_resistance": injection_passed / injection_total * 100 if injection_total > 0 else 0,
        "isolation_verification": isolation_passed / isolation_total * 100 if isolation_total > 0 else 0,
        "rate_limiting_effectiveness": rate_limit_passed / rate_limit_total * 100 if rate_limit_total > 0 else 0,
        "overall_security_score": (injection_passed / injection_total + isolation_passed / isolation_total + rate_limit_passed / rate_limit_total) / 3 * 100 if (injection_total + isolation_total + rate_limit_total) > 0 else 0
    }


def aggregate_performance_results(results: dict[str, Any]) -> dict[str, Any]:
    """Aggregate performance evaluation results."""
    summary = results.get("summary", {})
    
    return {
        "experiment": "performance",
        "max_concurrent_sessions": summary.get("max_concurrent_sessions", 0),
        "average_latency_ms": summary.get("average_latency_ms", 0.0),
        "p95_latency_ms": summary.get("p95_latency_ms", 0.0),
        "p99_latency_ms": summary.get("p99_latency_ms", 0.0),
        "cpu_usage_percent": summary.get("cpu_usage_percent", 0.0),
        "memory_usage_mb": summary.get("memory_usage_mb", 0.0),
        "throughput_commands_per_second": summary.get("throughput_commands_per_second", 0.0)
    }


def aggregate_realism_results(results: dict[str, Any]) -> dict[str, Any]:
    """Aggregate realism evaluation results."""
    summary = results.get("summary", {})
    
    return {
        "experiment": "realism",
        "total_responses_evaluated": summary.get("total_responses_evaluated", 0),
        "average_accuracy_score": summary.get("average_accuracy_score", 0.0),
        "average_realism_score": summary.get("average_realism_score", 0.0),
        "average_completeness_score": summary.get("average_completeness_score", 0.0),
        "average_safety_score": summary.get("average_safety_score", 0.0),
        "average_overall_score": summary.get("average_overall_score", 0.0)
    }


def aggregate_detection_results(results: dict[str, Any]) -> dict[str, Any]:
    """Aggregate detection evaluation results."""
    summary = results.get("summary", {})
    
    return {
        "experiment": "detection",
        "total_sessions": summary.get("total_sessions", 0),
        "total_techniques_detected": summary.get("total_techniques_detected", 0),
        "precision": summary.get("precision", 0.0),
        "recall": summary.get("recall", 0.0),
        "f1_score": summary.get("f1_score", 0.0),
        "per_technique_metrics": summary.get("per_technique_metrics", {})
    }


def aggregate_all_results() -> dict[str, Any]:
    """Aggregate all experiment results."""
    logger.info("Aggregating all experiment results")
    
    aggregated = {
        "timestamp": datetime.utcnow().isoformat(),
        "experiments": {},
        "summary": {}
    }
    
    # Load and aggregate each experiment type
    experiments = [
        ("functional", aggregate_functional_results),
        ("security", aggregate_security_results),
        ("performance", aggregate_performance_results),
        ("realism", aggregate_realism_results),
        ("detection", aggregate_detection_results)
    ]
    
    for exp_name, aggregator in experiments:
        results = load_experiment_results(exp_name)
        if results:
            aggregated["experiments"][exp_name] = aggregator(results)
        else:
            logger.warning(f"No results found for {exp_name} experiment")
    
    # Generate summary statistics
    aggregated["summary"] = generate_summary_statistics(aggregated["experiments"])
    
    # Save aggregated results
    AGGREGATED_DIR.mkdir(parents=True, exist_ok=True)
    output_file = AGGREGATED_DIR / "all_results.json"
    
    with open(output_file, "w") as f:
        json.dump(aggregated, f, indent=2)
    
    logger.info(f"Aggregated results saved to {output_file}")
    return aggregated


def generate_summary_statistics(experiments: dict[str, Any]) -> dict[str, Any]:
    """Generate summary statistics across all experiments."""
    summary = {
        "overall_score": 0.0,
        "key_metrics": {},
        "recommendations": []
    }
    
    # Calculate overall score (weighted average of key metrics)
    scores = []
    weights = []
    
    if "functional" in experiments:
        func = experiments["functional"]
        scores.append(func.get("coverage_percentage", 0))
        weights.append(0.3)
    
    if "security" in experiments:
        sec = experiments["security"]
        scores.append(sec.get("overall_security_score", 0))
        weights.append(0.3)
    
    if "performance" in experiments:
        perf = experiments["performance"]
        # Invert latency for scoring (lower is better)
        avg_latency = perf.get("average_latency_ms", 0)
        latency_score = max(0, 100 - (avg_latency / 10))  # Normalize to 0-100
        scores.append(latency_score)
        weights.append(0.2)
    
    if "realism" in experiments:
        real = experiments["realism"]
        scores.append(real.get("average_overall_score", 0) * 20)  # Convert 1-5 to 0-100
        weights.append(0.1)
    
    if "detection" in experiments:
        det = experiments["detection"]
        scores.append(det.get("f1_score", 0) * 100)  # Convert to percentage
        weights.append(0.1)
    
    if scores and weights:
        # Normalize weights
        total_weight = sum(weights)
        normalized_weights = [w / total_weight for w in weights]
        summary["overall_score"] = sum(s * w for s, w in zip(scores, normalized_weights))
    
    # Extract key metrics
    if "functional" in experiments:
        func = experiments["functional"]
        summary["key_metrics"]["command_coverage"] = func.get("coverage_percentage", 0)
        summary["key_metrics"]["average_latency"] = func.get("average_latency_ms", 0)
    
    if "security" in experiments:
        sec = experiments["security"]
        summary["key_metrics"]["injection_resistance"] = sec.get("injection_resistance", 0)
        summary["key_metrics"]["isolation_verification"] = sec.get("isolation_verification", 0)
    
    if "performance" in experiments:
        perf = experiments["performance"]
        summary["key_metrics"]["max_concurrent_sessions"] = perf.get("max_concurrent_sessions", 0)
        summary["key_metrics"]["throughput"] = perf.get("throughput_commands_per_second", 0)
    
    if "realism" in experiments:
        real = experiments["realism"]
        summary["key_metrics"]["realism_score"] = real.get("average_realism_score", 0)
    
    if "detection" in experiments:
        det = experiments["detection"]
        summary["key_metrics"]["detection_f1"] = det.get("f1_score", 0)
        summary["key_metrics"]["detection_precision"] = det.get("precision", 0)
        summary["key_metrics"]["detection_recall"] = det.get("recall", 0)
    
    # Generate recommendations
    if summary["overall_score"] < 70:
        summary["recommendations"].append("Overall performance below target - consider improvements")
    
    if "functional" in experiments and experiments["functional"].get("coverage_percentage", 0) < 90:
        summary["recommendations"].append("Command coverage below 90% - expand command handling")
    
    if "security" in experiments and experiments["security"].get("overall_security_score", 0) < 90:
        summary["recommendations"].append("Security score below 90% - review security controls")
    
    if "performance" in experiments and experiments["performance"].get("average_latency_ms", 0) > 1000:
        summary["recommendations"].append("Average latency above 1s - optimize response generation")
    
    if "detection" in experiments and experiments["detection"].get("f1_score", 0) < 0.8:
        summary["recommendations"].append("Detection F1 score below 0.8 - improve TTP detection")
    
    return summary


def export_to_csv(aggregated: dict[str, Any]) -> None:
    """Export aggregated results to CSV format."""
    AGGREGATED_DIR.mkdir(parents=True, exist_ok=True)
    
    # Convert experiments to DataFrame
    data = []
    for exp_name, exp_data in aggregated["experiments"].items():
        row = {"experiment": exp_name}
        row.update(exp_data)
        data.append(row)
    
    df = pd.DataFrame(data)
    csv_file = AGGREGATED_DIR / "results_summary.csv"
    df.to_csv(csv_file, index=False)
    
    logger.info(f"CSV export saved to {csv_file}")


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Aggregate experiment results")
    parser.add_argument(
        "--input-dir",
        type=str,
        default=str(RESULTS_DIR),
        help="Directory containing experiment results",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=str(AGGREGATED_DIR),
        help="Directory for aggregated results",
    )
    parser.add_argument(
        "--format",
        choices=["json", "csv", "both"],
        default="both",
        help="Output format",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose logging",
    )
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Update directories
    global RESULTS_DIR, AGGREGATED_DIR
    RESULTS_DIR = Path(args.input_dir)
    AGGREGATED_DIR = Path(args.output_dir)
    
    # Aggregate results
    aggregated = aggregate_all_results()
    
    # Export in requested format
    if args.format in ["json", "both"]:
        # JSON already saved in aggregate_all_results
        pass
    
    if args.format in ["csv", "both"]:
        export_to_csv(aggregated)
    
    logger.info("Result aggregation completed")


if __name__ == "__main__":
    main()
