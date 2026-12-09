#!/usr/bin/env python3
"""Generate publication-quality tables and figures from experiment results."""

import argparse
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

# Set style for publication-quality figures
plt.style.use('seaborn-v0_8')
sns.set_palette("husl")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).parent.parent
AGGREGATED_DIR = PROJECT_ROOT / "aggregated"
FIGURES_DIR = PROJECT_ROOT / "figures"
TABLES_DIR = PROJECT_ROOT / "tables"


def load_aggregated_results() -> dict[str, Any]:
    """Load aggregated results."""
    results_file = AGGREGATED_DIR / "all_results.json"
    if not results_file.exists():
        logger.error(f"Aggregated results not found: {results_file}")
        return {}
    
    with open(results_file) as f:
        return json.load(f)


def create_performance_table(results: dict[str, Any]) -> str:
    """Create performance metrics table."""
    perf = results.get("experiments", {}).get("performance", {})
    
    if not perf:
        return "No performance data available"
    
    table_data = {
        "Metric": [
            "Max Concurrent Sessions",
            "Average Latency (ms)",
            "P95 Latency (ms)",
            "P99 Latency (ms)",
            "CPU Usage (%)",
            "Memory Usage (MB)",
            "Throughput (cmd/s)"
        ],
        "Value": [
            perf.get("max_concurrent_sessions", "N/A"),
            perf.get("average_latency_ms", "N/A"),
            perf.get("p95_latency_ms", "N/A"),
            perf.get("p99_latency_ms", "N/A"),
            perf.get("cpu_usage_percent", "N/A"),
            perf.get("memory_usage_mb", "N/A"),
            perf.get("throughput_commands_per_second", "N/A")
        ]
    }
    
    df = pd.DataFrame(table_data)
    
    # Save as LaTeX table
    TABLES_DIR.mkdir(parents=True, exist_ok=True)
    latex_file = TABLES_DIR / "performance_metrics.tex"
    
    with open(latex_file, 'w') as f:
        f.write("\\begin{table}[htbp]\n")
        f.write("\\centering\n")
        f.write("\\caption{Performance Metrics}\n")
        f.write("\\label{tab:performance}\n")
        f.write("\\begin{tabular}{lr}\n")
        f.write("\\hline\n")
        f.write("Metric & Value \\\\\n")
        f.write("\\hline\n")
        
        for _, row in df.iterrows():
            f.write(f"{row['Metric']} & {row['Value']} \\\\\n")
        
        f.write("\\hline\n")
        f.write("\\end{tabular}\n")
        f.write("\\end{table}\n")
    
    logger.info(f"Performance table saved to {latex_file}")
    return str(latex_file)


def create_security_table(results: dict[str, Any]) -> str:
    """Create security metrics table."""
    sec = results.get("experiments", {}).get("security", {})
    
    if not sec:
        return "No security data available"
    
    table_data = {
        "Security Control": [
            "Prompt Injection Resistance",
            "Isolation Verification",
            "Rate Limiting Effectiveness",
            "Overall Security Score"
        ],
        "Score (%)": [
            sec.get("injection_resistance", "N/A"),
            sec.get("isolation_verification", "N/A"),
            sec.get("rate_limiting_effectiveness", "N/A"),
            sec.get("overall_security_score", "N/A")
        ]
    }
    
    df = pd.DataFrame(table_data)
    
    # Save as LaTeX table
    TABLES_DIR.mkdir(parents=True, exist_ok=True)
    latex_file = TABLES_DIR / "security_metrics.tex"
    
    with open(latex_file, 'w') as f:
        f.write("\\begin{table}[htbp]\n")
        f.write("\\centering\n")
        f.write("\\caption{Security Metrics}\n")
        f.write("\\label{tab:security}\n")
        f.write("\\begin{tabular}{lr}\n")
        f.write("\\hline\n")
        f.write("Security Control & Score (")
        f.write("\\%")
        f.write(") \\\\\n")
        f.write("\\hline\n")
        
        for _, row in df.iterrows():
            f.write(f"{row['Security Control']} & {row['Score (%)']} \\\\\n")
        
        f.write("\\hline\n")
        f.write("\\end{tabular}\n")
        f.write("\\end{table}\n")
    
    logger.info(f"Security table saved to {latex_file}")
    return str(latex_file)


def create_detection_table(results: dict[str, Any]) -> str:
    """Create detection metrics table."""
    det = results.get("experiments", {}).get("detection", {})
    
    if not det:
        return "No detection data available"
    
    table_data = {
        "Metric": [
            "Total Sessions",
            "Total Techniques Detected",
            "Precision",
            "Recall",
            "F1 Score"
        ],
        "Value": [
            det.get("total_sessions", "N/A"),
            det.get("total_techniques_detected", "N/A"),
            f"{det.get('precision', 0):.3f}",
            f"{det.get('recall', 0):.3f}",
            f"{det.get('f1_score', 0):.3f}"
        ]
    }
    
    df = pd.DataFrame(table_data)
    
    # Save as LaTeX table
    TABLES_DIR.mkdir(parents=True, exist_ok=True)
    latex_file = TABLES_DIR / "detection_metrics.tex"
    
    with open(latex_file, 'w') as f:
        f.write("\\begin{table}[htbp]\n")
        f.write("\\centering\n")
        f.write("\\caption{Detection Metrics}\n")
        f.write("\\label{tab:detection}\n")
        f.write("\\begin{tabular}{lr}\n")
        f.write("\\hline\n")
        f.write("Metric & Value \\\\\n")
        f.write("\\hline\n")
        
        for _, row in df.iterrows():
            f.write(f"{row['Metric']} & {row['Value']} \\\\\n")
        
        f.write("\\hline\n")
        f.write("\\end{tabular}\n")
        f.write("\\end{table}\n")
    
    logger.info(f"Detection table saved to {latex_file}")
    return str(latex_file)


def create_performance_chart(results: dict[str, Any]) -> str:
    """Create performance metrics chart."""
    perf = results.get("experiments", {}).get("performance", {})
    
    if not perf:
        return "No performance data available"
    
    # Create bar chart for key metrics
    fig, ax = plt.subplots(figsize=(10, 6))
    
    metrics = [
        "Average Latency\n(ms)",
        "P95 Latency\n(ms)",
        "P99 Latency\n(ms)",
        "CPU Usage\n(%)",
        "Memory Usage\n(%)"
    ]
    
    values = [
        perf.get("average_latency_ms", 0),
        perf.get("p95_latency_ms", 0),
        perf.get("p99_latency_ms", 0),
        perf.get("cpu_usage_percent", 0),
        perf.get("memory_usage_mb", 0) / 1024 * 100  # Convert to percentage (assuming 1GB baseline)
    ]
    
    bars = ax.bar(metrics, values, color='steelblue', alpha=0.7)
    
    # Add value labels on bars
    for bar, value in zip(bars, values):
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height + 0.01,
                f'{value:.1f}', ha='center', va='bottom', fontsize=9)
    
    ax.set_ylabel('Value')
    ax.set_title('MiragePot Performance Metrics')
    ax.set_xticks(range(len(metrics)))
    ax.set_xticklabels(metrics)
    plt.xticks(rotation=45, ha='right')
    plt.tight_layout()
    
    # Save figure
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    fig_file = FIGURES_DIR / "performance_metrics.png"
    plt.savefig(fig_file, dpi=300, bbox_inches='tight')
    plt.close()
    
    logger.info(f"Performance chart saved to {fig_file}")
    return str(fig_file)


def create_security_chart(results: dict[str, Any]) -> str:
    """Create security metrics chart."""
    sec = results.get("experiments", {}).get("security", {})
    
    if not sec:
        return "No security data available"
    
    # Create radar chart for security metrics
    categories = [
        'Injection\nResistance',
        'Isolation\nVerification',
        'Rate Limiting\nEffectiveness',
        'Overall\nSecurity'
    ]
    
    values = [
        sec.get("injection_resistance", 0),
        sec.get("isolation_verification", 0),
        sec.get("rate_limiting_effectiveness", 0),
        sec.get("overall_security_score", 0)
    ]
    
    # Number of variables
    N = len(categories)
    
    # Compute angle for each category
    angles = [n / float(N) * 2 * 3.14159 for n in range(N)]
    angles += angles[:1]
    
    # Repeat first value to close the polygon
    values += values[:1]
    
    # Initialize the spider plot
    fig, ax = plt.subplots(figsize=(8, 8), subplot_kw=dict(projection='polar'))
    
    # Draw the spider plot
    ax.plot(angles, values, 'o-', linewidth=2, color='steelblue', alpha=0.7)
    ax.fill(angles, values, alpha=0.25, color='steelblue')
    
    # Add category labels
    plt.xticks(angles[:-1], categories, size=12)
    
    # Set y-axis limits and labels
    ax.set_ylim(0, 100)
    ax.set_yticks([20, 40, 60, 80, 100])
    ax.set_yticklabels(['20%', '40%', '60%', '80%', '100%'], size=8)
    ax.grid(True)
    
    plt.title('MiragePot Security Metrics', size=15, y=1.1)
    plt.tight_layout()
    
    # Save figure
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    fig_file = FIGURES_DIR / "security_metrics.png"
    plt.savefig(fig_file, dpi=300, bbox_inches='tight')
    plt.close()
    
    logger.info(f"Security chart saved to {fig_file}")
    return str(fig_file)


def create_detection_chart(results: dict[str, Any]) -> str:
    """Create detection metrics chart."""
    det = results.get("experiments", {}).get("detection", {})
    
    if not det:
        return "No detection data available"
    
    # Create bar chart for detection metrics
    fig, ax = plt.subplots(figsize=(8, 6))
    
    metrics = ["Precision", "Recall", "F1 Score"]
    values = [
        det.get("precision", 0),
        det.get("recall", 0),
        det.get("f1_score", 0)
    ]
    
    bars = ax.bar(metrics, values, color=['green', 'orange', 'blue'], alpha=0.7)
    
    # Add value labels on bars
    for bar, value in zip(bars, values):
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height + 0.01,
                f'{value:.3f}', ha='center', va='bottom', fontsize=10)
    
    ax.set_ylabel('Score')
    ax.set_title('MiragePot Detection Performance')
    ax.set_ylim(0, 1.1)
    plt.tight_layout()
    
    # Save figure
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    fig_file = FIGURES_DIR / "detection_metrics.png"
    plt.savefig(fig_file, dpi=300, bbox_inches='tight')
    plt.close()
    
    logger.info(f"Detection chart saved to {fig_file}")
    return str(fig_file)


def create_summary_chart(results: dict[str, Any]) -> str:
    """Create summary metrics chart."""
    summary = results.get("summary", {})
    
    if not summary:
        return "No summary data available"
    
    # Create comprehensive summary chart
    fig, axes = plt.subplots(2, 2, figsize=(12, 10))
    
    # Overall score
    overall_score = summary.get("overall_score", 0)
    axes[0, 0].barh(['Overall Score'], [overall_score], color='steelblue')
    axes[0, 0].set_xlim(0, 100)
    axes[0, 0].set_title('Overall Performance Score')
    axes[0, 0].set_xlabel('Score (%)')
    
    # Key metrics
    key_metrics = summary.get("key_metrics", {})
    if key_metrics:
        metrics = list(key_metrics.keys())
        values = list(key_metrics.values())
        
        # Normalize values for visualization
        normalized_values = []
        for metric, value in zip(metrics, values):
            if isinstance(value, (int, float)):
                if metric in ['command_coverage', 'injection_resistance', 'isolation_verification']:
                    normalized_values.append(value)
                elif metric in ['average_latency', 'detection_f1', 'detection_precision', 'detection_recall']:
                    normalized_values.append(value * 100 if value <= 1 else value)
                else:
                    normalized_values.append(min(value / 10, 100))  # Normalize to 0-100
            else:
                normalized_values.append(0)
        
        axes[0, 1].barh(metrics, normalized_values, color='coral')
        axes[0, 1].set_xlim(0, 100)
        axes[0, 1].set_title('Key Metrics (Normalized)')
        axes[0, 1].set_xlabel('Normalized Score (%)')
    
    # Recommendations
    recommendations = summary.get("recommendations", [])
    if recommendations:
        axes[1, 0].text(0.1, 0.9, "Recommendations:", fontsize=12, fontweight='bold', transform=axes[1, 0].transAxes)
        for i, rec in enumerate(recommendations):
            axes[1, 0].text(0.1, 0.8 - i*0.1, f"• {rec}", fontsize=10, transform=axes[1, 0].transAxes)
        axes[1, 0].set_xlim(0, 1)
        axes[1, 0].set_ylim(0, 1)
        axes[1, 0].axis('off')
    else:
        axes[1, 0].text(0.5, 0.5, "No recommendations", ha='center', va='center', transform=axes[1, 0].transAxes)
        axes[1, 0].axis('off')
    
    # Experiment breakdown
    experiments = results.get("experiments", {})
    if experiments:
        exp_names = list(experiments.keys())
        exp_scores = []
        
        for exp_name in exp_names:
            exp_data = experiments[exp_name]
            if "overall_score" in exp_data:
                exp_scores.append(exp_data["overall_score"])
            elif "coverage_percentage" in exp_data:
                exp_scores.append(exp_data["coverage_percentage"])
            elif "overall_security_score" in exp_data:
                exp_scores.append(exp_data["overall_security_score"])
            else:
                exp_scores.append(0)
        
        axes[1, 1].bar(exp_names, exp_scores, color='lightgreen')
        axes[1, 1].set_ylabel('Score (%)')
        axes[1, 1].set_title('Experiment Scores')
        axes[1, 1].set_ylim(0, 100)
        plt.setp(axes[1, 1].xaxis.get_majorticklabels(), rotation=45, ha='right')
    else:
        axes[1, 1].text(0.5, 0.5, "No experiment data", ha='center', va='center', transform=axes[1, 1].transAxes)
        axes[1, 1].axis('off')
    
    plt.tight_layout()
    
    # Save figure
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    fig_file = FIGURES_DIR / "summary_metrics.png"
    plt.savefig(fig_file, dpi=300, bbox_inches='tight')
    plt.close()
    
    logger.info(f"Summary chart saved to {fig_file}")
    return str(fig_file)


def generate_all_tables_and_figures(results: dict[str, Any]) -> dict[str, str]:
    """Generate all tables and figures."""
    logger.info("Generating tables and figures")
    
    outputs = {}
    
    # Tables
    outputs["performance_table"] = create_performance_table(results)
    outputs["security_table"] = create_security_table(results)
    outputs["detection_table"] = create_detection_table(results)
    
    # Figures
    outputs["performance_chart"] = create_performance_chart(results)
    outputs["security_chart"] = create_security_chart(results)
    outputs["detection_chart"] = create_detection_chart(results)
    outputs["summary_chart"] = create_summary_chart(results)
    
    # Save outputs manifest
    manifest_file = PROJECT_ROOT / "tables_and_figures_manifest.json"
    with open(manifest_file, "w") as f:
        json.dump({
            "timestamp": datetime.utcnow().isoformat(),
            "outputs": outputs
        }, f, indent=2)
    
    logger.info(f"Tables and figures manifest saved to {manifest_file}")
    return outputs


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Generate tables and figures")
    parser.add_argument(
        "--input",
        type=str,
        default=str(AGGREGATED_DIR / "all_results.json"),
        help="Path to aggregated results file",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=str(PROJECT_ROOT),
        help="Output directory for tables and figures",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose logging",
    )
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Load results
    results = load_aggregated_results()
    if not results:
        logger.error("No results available for table/figure generation")
        return
    
    # Generate tables and figures
    outputs = generate_all_tables_and_figures(results)
    
    logger.info("Table and figure generation completed")
    logger.info(f"Generated {len(outputs)} outputs")


if __name__ == "__main__":
    main()
