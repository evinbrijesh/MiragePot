# MiragePot Reproducibility Guide

**Version:** 1.0  
**Date:** 2026-12-08  
**Purpose:** Step-by-step guide for reproducing MiragePot research results

---

## 1. Introduction

This guide provides comprehensive instructions for reproducing the MiragePot evaluation results. Following these steps ensures that researchers can replicate the experiments and verify the findings.

### 1.1 Prerequisites

**Hardware Requirements:**
- CPU: 8+ cores recommended
- RAM: 16GB minimum (32GB for LLM)
- Storage: 100GB SSD
- Network: Stable internet connection

**Software Requirements:**
- Operating System: Ubuntu 22.04 LTS (or compatible)
- Python: 3.10 or higher
- Docker: 20.10 or higher
- Git: Latest version
- Ollama: Latest stable version

**Knowledge Requirements:**
- Basic Linux command line
- Python programming
- Docker containerization
- Basic cybersecurity concepts

### 1.2 Time Requirements

- **Setup Time:** 30-60 minutes
- **Experiment Time:** 2-8 hours (depending on experiments)
- **Analysis Time:** 1-2 hours
- **Total Time:** 4-12 hours

---

## 2. Environment Setup

### 2.1 System Preparation

**Update System:**
```bash
sudo apt update && sudo apt upgrade -y
```

**Install Dependencies:**
```bash
# Python dependencies
sudo apt install -y python3-pip python3-venv python3-dev

# Docker dependencies
sudo apt install -y docker.io docker-compose

# Additional tools
sudo apt install -y git curl wget htop iotop
```

**Configure Docker:**
```bash
# Add user to docker group
sudo usermod -aG docker $USER

# Restart docker service
sudo systemctl restart docker

# Verify docker access
docker --version
docker compose version
```

### 2.2 Repository Setup

**Clone Repository:**
```bash
# Clone the repository
git clone https://github.com/evinbrijesh/MiragePot.git
cd MiragePot

# Checkout specific commit for reproducibility
git checkout <commit_hash>
```

**Install Python Dependencies:**
```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install package in development mode
pip install -e .

# Install development dependencies
pip install -e ".[dev]"
```

**Verify Installation:**
```bash
# Check Python version
python --version

# Check package installation
pip show miragepot

# Run tests to verify
pytest tests/ -v --tb=short
```

### 2.3 Ollama Setup

**Install Ollama:**
```bash
# Install Ollama
curl -fsSL https://ollama.ai/install.sh | sh

# Start Ollama service
ollama serve &

# Verify Ollama is running
ollama list
```

**Download LLM Model:**
```bash
# Pull Phi-3 model (primary model)
ollama pull phi3

# Pull fast model for simple commands
ollama pull phi3:mini

# Verify models are available
ollama list
```

**Configure Ollama:**
```bash
# Set environment variables
export OLLAMA_HOST=0.0.0.0
export OLLAMA_MODELS=/path/to/models

# Restart Ollama with new configuration
pkill ollama
ollama serve &
```

### 2.4 Configuration Setup

**Create Configuration Files:**
```bash
# Create research artifacts directory
mkdir -p research_artifacts/{configs,experiments,benchmarks,scripts,results,figures,tables}

# Copy example configurations
cp research_artifacts/configs/*.yaml.example research_artifacts/configs/
```

**Configure Environment Variables:**
```bash
# Create .env file
cat > .env << EOF
# SSH Configuration
MIRAGEPOT_SSH_PORT=2222
MIRAGEPOT_SSH_HOST=0.0.0.0

# LLM Configuration
MIRAGEPOT_LLM_MODEL=phi3
MIRAGEPOT_LLM_TEMPERATURE=0.7
MIRAGEPOT_LLM_TIMEOUT=30

# Dashboard Configuration
MIRAGEPOT_DASHBOARD_PASSWORD=your_secure_password
MIRAGEPOT_DASHBOARD_PORT=8501

# Metrics Configuration
MIRAGEPOT_METRICS_ENABLED=true
MIRAGEPOT_METRICS_PORT=9090

# Security Configuration
MIRAGEPOT_RATE_LIMITING_ENABLED=true
MIRAGEPOT_INJECTION_DETECTION=true
MIRAGEPOT_OUTPUT_VALIDATION=true

# Logging
MIRAGEPOT_LOG_LEVEL=INFO
EOF
```

**Verify Configuration:**
```bash
# Check environment variables
env | grep MIRAGEPOT

# Test configuration loading
python -c "from miragepot.config import get_config; print(get_config())"
```

---

## 3. Data Preparation

### 3.1 Benchmark Datasets

**Download or Create Datasets:**
```bash
# Create benchmark directory
mkdir -p research_artifacts/benchmarks

# Copy dataset schema
cp research_artifacts/benchmarks/dataset_schema.json research_artifacts/benchmarks/

# Create synthetic datasets (if not provided)
python scripts/create_synthetic_datasets.py
```

**Validate Datasets:**
```bash
# Validate dataset schema
python scripts/validate_datasets.py research_artifacts/benchmarks/

# Check dataset integrity
python scripts/check_dataset_integrity.py research_artifacts/benchmarks/
```

### 3.2 Ground Truth Annotations

**Prepare Annotations:**
```bash
# Create annotation directory
mkdir -p research_artifacts/annotations

# Copy annotation format
cp research_artifacts/GROUND_TRUTH_ANNOTATION.md research_artifacts/annotations/

# Load existing annotations (if available)
python scripts/load_annotations.py research_artifacts/annotations/
```

**Validate Annotations:**
```bash
# Validate annotation format
python scripts/validate_annotations.py research_artifacts/annotations/

# Check inter-annotator agreement
python scripts/calculate_agreement.py research_artifacts/annotations/
```

---

## 4. Experiment Execution

### 4.1 Pre-Experiment Checklist

**System Verification:**
```bash
# Check system resources
free -h
 df -h
 nproc

# Check Docker status
docker ps

# Check Ollama status
ollama list

# Check network connectivity
ping -c 3 8.8.8.8
```

**MiragePot Verification:**
```bash
# Start MiragePot in test mode
python run.py --port 2222 --log-level DEBUG &

# Wait for startup
sleep 10

# Test SSH connection
ssh -o StrictHostKeyChecking=no root@localhost -p 2222

# Test command execution
whoami
exit

# Stop MiragePot
pkill -f "python run.py"
```

### 4.2 Running Individual Experiments

**Functional Evaluation:**
```bash
# Run functional evaluation
python research_artifacts/scripts/run_experiments.py --experiment functional_eval

# Check results
cat research_artifacts/results/functional_eval.json
```

**Security Evaluation:**
```bash
# Run security evaluation
python research_artifacts/scripts/run_experiments.py --experiment security_eval

# Check results
cat research_artifacts/results/security_eval.json
```

**Performance Evaluation:**
```bash
# Run performance evaluation
python research_artifacts/scripts/run_experiments.py --experiment performance_eval

# Check results
cat research_artifacts/results/performance_eval.json
```

**Realism Evaluation:**
```bash
# Run realism evaluation
python research_artifacts/scripts/run_experiments.py --experiment realism_eval

# Check results
cat research_artifacts/results/realism_eval.json
```

**Detection Evaluation:**
```bash
# Run detection evaluation
python research_artifacts/scripts/run_experiments.py --experiment detection_eval

# Check results
cat research_artifacts/results/detection_eval.json
```

### 4.3 Running All Experiments

**Execute All Experiments:**
```bash
# Run all experiments
python research_artifacts/scripts/run_experiments.py --all

# Monitor progress
tail -f research_artifacts/logs/experiment.log
```

**Parallel Execution (Optional):**
```bash
# Run experiments in parallel (if supported)
python research_artifacts/scripts/run_experiments.py --all --parallel
```

### 4.4 Experiment Monitoring

**Real-time Monitoring:**
```bash
# Monitor system resources
htop

# Monitor MiragePot logs
tail -f data/logs/*.log

# Monitor experiment progress
tail -f research_artifacts/logs/*.log
```

**Performance Monitoring:**
```bash
# Monitor CPU usage
top -p $(pgrep -f miragepot)

# Monitor memory usage
ps aux | grep miragepot

# Monitor network traffic
sudo tcpdump -i eth0 port 2222
```

---

## 5. Results Analysis

### 5.1 Aggregate Results

**Aggregate All Results:**
```bash
# Aggregate experiment results
python research_artifacts/scripts/aggregate_results.py

# Check aggregated results
cat research_artifacts/aggregated/all_results.json
```

**Export to CSV:**
```bash
# Export results to CSV
python research_artifacts/scripts/aggregate_results.py --format csv

# Check CSV file
cat research_artifacts/aggregated/results_summary.csv
```

### 5.2 Generate Visualizations

**Generate Tables and Figures:**
```bash
# Generate publication-quality tables and figures
python research_artifacts/scripts/generate_figures.py

# Check generated files
ls -la research_artifacts/figures/
ls -la research_artifacts/tables/
```

**Custom Visualizations:**
```bash
# Create custom analysis notebook
jupyter notebook research_artifacts/analysis.ipynb

# Run analysis script
python research_artifacts/scripts/custom_analysis.py
```

### 5.3 Statistical Analysis

**Run Statistical Tests:**
```bash
# Perform statistical analysis
python research_artifacts/scripts/statistical_analysis.py

# Generate statistical report
python research_artifacts/scripts/generate_stats_report.py
```

**Sensitivity Analysis:**
```bash
# Test robustness of results
python research_artifacts/scripts/sensitivity_analysis.py
```

---

## 6. Verification and Validation

### 6.1 Result Verification

**Verify Results:**
```bash
# Verify result integrity
python scripts/verify_results.py research_artifacts/results/

# Check for anomalies
python scripts/check_anomalies.py research_artifacts/results/

# Validate against expected ranges
python scripts/validate_results.py research_artifacts/results/
```

**Reproducibility Check:**
```bash
# Re-run experiments with same configuration
python research_artifacts/scripts/run_experiments.py --all --verify

# Compare results
python scripts/compare_results.py research_artifacts/results/ research_artifacts/results_verify/
```

### 6.2 Quality Assurance

**Code Review:**
```bash
# Run code quality checks
black --check miragepot/
ruff check miragepot/
mypy miragepot/

# Run security checks
bandit -r miragepot/
safety check
```

**Test Coverage:**
```bash
# Run tests with coverage
pytest tests/ --cov=miragepot --cov-report=html --cov-report=term

# Check coverage report
open htmlcov/index.html
```

---

## 7. Documentation and Reporting

### 7.1 Experiment Documentation

**Create Experiment Report:**
```bash
# Generate experiment report
python scripts/generate_experiment_report.py > research_artifacts/experiment_report.md

# Review and edit report
nano research_artifacts/experiment_report.md
```

**Update Metadata:**
```bash
# Update experiment metadata
python scripts/update_metadata.py research_artifacts/experiment_metadata.json
```

### 7.2 Reproducibility Package

**Create Reproducibility Package:**
```bash
# Package all necessary files
tar -czf miragepot_reproducibility_package.tar.gz \
  research_artifacts/ \
  miragepot/ \
  tests/ \
  docs/ \
  docker/ \
  scripts/ \
  .env.example \
  pyproject.toml \
  README.md \
  LICENSE

# Verify package integrity
tar -tzf miragepot_reproducibility_package.tar.gz
```

**Create Checksums:**
```bash
# Generate checksums
sha256sum miragepot_reproducibility_package.tar.gz > checksums.txt

# Verify checksums
sha256sum -c checksums.txt
```

---

## 8. Troubleshooting

### 8.1 Common Issues

**Ollama Connection Issues:**
```bash
# Check Ollama status
ollama list

# Restart Ollama
pkill ollama
ollama serve &

# Check Ollama logs
journalctl -u ollama -f
```

**Docker Issues:**
```bash
# Check Docker status
docker ps
docker compose ps

# Restart Docker services
cd docker/
docker compose down
docker compose up -d
```

**Python Issues:**
```bash
# Check Python version
python --version

# Reinstall dependencies
pip install -e . --force-reinstall

# Check for conflicts
pip check
```

### 8.2 Performance Issues

**Slow Response Times:**
```bash
# Check system resources
top
htop
free -h

# Check LLM model loading
ollama ps

# Optimize configuration
# Adjust LLM temperature, timeout, etc.
```

**Memory Issues:**
```bash
# Check memory usage
free -h
ps aux | grep miragepot

# Adjust memory limits
# Modify Docker or system limits
```

**Network Issues:**
```bash
# Check network connectivity
ping -c 3 8.8.8.8
curl -I http://localhost:11434

# Check firewall rules
sudo ufw status
sudo iptables -L
```

### 8.3 Data Issues

**Missing Data:**
```bash
# Check data directories
ls -la data/logs/
ls -la research_artifacts/results/

# Verify data integrity
python scripts/check_data_integrity.py
```

**Corrupted Data:**
```bash
# Restore from backup
cp backup/data/logs/* data/logs/

# Validate data format
python scripts/validate_data.py data/logs/
```

---

## 9. Advanced Usage

### 9.1 Custom Experiments

**Create Custom Experiment:**
```bash
# Copy experiment template
cp research_artifacts/experiments/template.yaml research_artifacts/experiments/custom_experiment.yaml

# Edit configuration
nano research_artifacts/experiments/custom_experiment.yaml

# Run custom experiment
python research_artifacts/scripts/run_experiments.py --experiment custom_experiment
```

**Modify Datasets:**
```bash
# Create custom dataset
python scripts/create_custom_dataset.py --output research_artifacts/benchmarks/custom_dataset.json

# Use custom dataset in experiment
# Update experiment configuration to reference custom dataset
```

### 9.2 Batch Processing

**Process Multiple Experiments:**
```bash
# Create batch script
cat > run_batch.sh << 'EOF'
#!/bin/bash
for exp in functional_eval security_eval performance_eval realism_eval detection_eval; do
    echo "Running $exp..."
    python research_artifacts/scripts/run_experiments.py --experiment $exp
    echo "Completed $exp"
done
EOF

chmod +x run_batch.sh
./run_batch.sh
```

**Parallel Processing:**
```bash
# Run experiments in parallel
python research_artifacts/scripts/run_experiments.py --all --parallel --workers 4
```

### 9.3 Integration with CI/CD

**GitHub Actions Integration:**
```yaml
# .github/workflows/research.yml
name: Research Experiments
on: [push, pull_request]

jobs:
  experiments:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Set up Python
        uses: actions/setup-python@v2
        with:
          python-version: '3.10'
      - name: Install dependencies
        run: pip install -e .
      - name: Run experiments
        run: python research_artifacts/scripts/run_experiments.py --all
      - name: Upload results
        uses: actions/upload-artifact@v2
        with:
          name: experiment-results
          path: research_artifacts/results/
```

---

## 10. Best Practices

### 10.1 Reproducibility Checklist

- [ ] All dependencies documented
- [ ] Environment variables configured
- [ ] Random seeds fixed
- [ ] Configuration files versioned
- [ ] Data sources documented
- [ ] Experiment procedures followed
- [ ] Results verified
- [ ] Documentation complete

### 10.2 Quality Assurance

- [ ] Code reviewed
- [ ] Tests passing
- [ ] Security checks passed
- [ ] Performance benchmarks met
- [ ] Results validated
- [ ] Documentation updated

### 10.3 Documentation Standards

- [ ] Clear step-by-step instructions
- [ ] Code examples provided
- [ ] Troubleshooting guide included
- [ ] Expected outputs documented
- [ ] Version information included

---

## 11. Support and Resources

### 11.1 Getting Help

**Documentation:**
- Repository README
- Technical documentation
- API documentation
- Troubleshooting guide

**Community:**
- GitHub Issues
- Discussion forums
- Stack Overflow
- Research community

**Contact:**
- Email: research@miragepot.org
- GitHub: @evinbrijesh
- Documentation: https://github.com/evinbrijesh/MiragePot

### 11.2 Additional Resources

**Related Papers:**
- Honeypot research papers
- LLM security research
- Cybersecurity evaluation methods
- Reproducibility guidelines

**Tools and Libraries:**
- Ollama documentation
- Paramiko documentation
- Docker documentation
- Python testing frameworks

---

## 12. Conclusion

This reproducibility guide provides comprehensive instructions for reproducing MiragePot research results. Following these steps ensures that researchers can replicate experiments, verify findings, and build upon the work.

The guide emphasizes best practices for reproducible research, including proper documentation, version control, and quality assurance. By following these procedures, researchers can ensure the reliability and validity of their results.

For questions or issues, please refer to the troubleshooting section or contact the research team.

---

**Document Version:** 1.0  
**Last Updated:** 2026-12-08  
**Author:** MiragePot Research Team  
**Review Cycle:** Quarterly  
**Next Review:** 2027-03-08
