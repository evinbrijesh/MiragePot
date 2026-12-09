# Experiment Configuration

**Version:** 1.0  
**Date:** 2026-12-08  
**Purpose:** Standardized experiment configuration for reproducibility

---

## 1. Configuration Overview

This document defines the standard configuration parameters for all MiragePot experiments. Consistent configuration ensures reproducible results and fair comparisons.

### 1.1 Configuration Hierarchy

```
Base Configuration
    ├── Environment Configuration
    ├── MiragePot Configuration
    ├── LLM Configuration
    ├── Monitoring Configuration
    └── Experiment-Specific Overrides
```

### 1.2 Configuration Files

- `config/base.yaml` - Base configuration
- `config/environment.yaml` - Environment-specific settings
- `config/miragepot.yaml` - MiragePot-specific settings
- `config/llm.yaml` - LLM configuration
- `config/monitoring.yaml` - Monitoring setup
- `experiments/*.yaml` - Experiment-specific configurations

---

## 2. Base Configuration

### 2.1 System Configuration

```yaml
# config/base.yaml
system:
  name: "MiragePot"
  version: "0.1.0"
  environment: "evaluation"
  timezone: "UTC"
  
hardware:
  cpu_cores: 8
  memory_gb: 16
  storage_gb: 100
  network_bandwidth_mbps: 1000
  
software:
  os: "Ubuntu 22.04 LTS"
  python_version: "3.10"
  docker_version: "20.10+"
  
dependencies:
  paramiko: "4.0.0"
  ollama: "0.1.0"
  streamlit: "1.30.0"
  prometheus_client: "0.19.0"
  pandas: "2.0.0"
  plotly: "5.18.0"
```

### 2.2 Network Configuration

```yaml
network:
  ssh_port: 2222
  dashboard_port: 8501
  metrics_port: 9090
  grafana_port: 3000
  prometheus_port: 9091
  
  bind_address: "0.0.0.0"
  allowed_networks:
    - "192.168.1.0/24"
    - "10.0.0.0/8"
  
  firewall:
    enabled: true
    rules:
      - port: 2222
        protocol: "tcp"
        action: "allow"
      - port: 8501
        protocol: "tcp"
        action: "allow"
        source: "192.168.1.0/24"
```

---

## 3. MiragePot Configuration

### 3.1 Core Settings

```yaml
# config/miragepot.yaml
miragepot:
  # SSH Configuration
  ssh:
    host: "0.0.0.0"
    port: 2222
    host_key_path: "data/host.key"
    host_key_bits: 4096
    max_connections: 100
    connection_timeout: 30
    
  # Command Processing
  commands:
    max_length: 4096
    timeout: 30
    cache_enabled: true
    cache_path: "data/cache.json"
    synthesis_enabled: true
    
  # Session Management
  sessions:
    max_duration: 3600  # 1 hour
    max_commands: 1000
    state_persistence: false
    logging_enabled: true
    log_path: "data/logs/"
    
  # Security
  security:
    rate_limiting:
      enabled: true
      max_connections_per_ip: 10
      max_sessions_per_ip: 5
      global_max_connections: 100
      
    input_validation:
      enabled: true
      max_command_length: 4096
      injection_detection: true
      unicode_normalization: true
      
    output_validation:
      enabled: true
      ai_reference_detection: true
      honeypot_signature_removal: true
      content_sanitization: true
```

### 3.2 Defense Configuration

```yaml
defense:
  threat_scoring:
    enabled: true
    weights:
      reconnaissance: 10
      credential_access: 30
      privilege_escalation: 50
      lateral_movement: 40
      execution: 60
      persistence: 70
      exfiltration: 80
      impact: 90
      
  tarpit:
    enabled: true
    min_delay_ms: 50
    max_delay_ms: 5000
    score_thresholds:
      low: 0-20
      medium: 21-50
      high: 51-100
      critical: 100+
    
  rate_limiting:
    enabled: true
    requests_per_minute: 60
    burst_size: 10
    
  blocking:
    enabled: true
    block_duration: 3600
    auto_unblock: true
```

---

## 4. LLM Configuration

### 4.1 Model Settings

```yaml
# config/llm.yaml
llm:
  provider: "ollama"
  base_url: "http://localhost:11434"
  
  # Primary Model
  model:
    name: "phi3"
    version: "latest"
    temperature: 0.7
    top_p: 0.9
    max_tokens: 500
    timeout: 30
    
  # Fast Model (for simple commands)
  fast_model:
    enabled: true
    name: "phi3:mini"
    temperature: 0.3
    max_tokens: 200
    timeout: 10
    
  # Model Routing
  routing:
    simple_commands:
      - "ls"
      - "pwd"
      - "whoami"
      - "id"
      - "uname"
      - "hostname"
      - "date"
      - "df"
      - "free"
      - "ps"
      - "top"
      - "w"
      - "last"
      - "history"
      - "env"
      - "printenv"
      - "ip"
      - "ifconfig"
      - "ss"
      - "netstat"
      - "du"
      - "tree"
      - "file"
      - "which"
      - "whereis"
      - "wc"
      - "sort"
      - "uniq"
      - "grep"
      - "find"
      - "locate"
      - "md5sum"
      - "sha256sum"
      - "uptime"
      - "who"
      - "groups"
      - "tty"
      - "clear"
      - "banner"
      - "cal"
      - "finger"
    
    complex_patterns:
      - "[|;&`$]"
      - "\\$\\("
      - ">>"
      - "2>"
      - "\\b(sudo|su|chmod|chown|useradd|passwd|iptables|ufw|systemctl|service|crontab|mount|dd|mkfs|fdisk|nc|ncat|socat|ssh|scp|wget|curl)\\b"
```

### 4.2 Prompt Configuration

```yaml
prompts:
  system_prompt_path: "data/system_prompt.txt"
  system_prompt_fallback: "You are a Linux terminal. Respond with realistic command output only."
  
  user_prompt_template: |
    Session state summary (JSON): {session_state}
    User command: {command}
    
    Instructions:
    - Respond as a real Linux terminal would
    - Output only what the terminal would show
    - No explanations or meta-commentary
    - Match the format of real command output
    - Keep responses concise and realistic
  
  context_window: 4096
  include_history: true
  max_history_commands: 10
```

### 4.3 Response Validation

```yaml
validation:
  enabled: true
  
  ai_reference_detection:
    enabled: true
    patterns:
      - "as an ai"
      - "i cannot"
      - "i'm unable"
      - "as a language model"
      - "i don't have access"
      - "i can't help with that"
    
  honeypot_signature_removal:
    enabled: true
    patterns:
      - "miragepot"
      - "honeypot"
      - "cowrie"
      - "dionaea"
      - "artillery"
      - "glastopf"
      - "kippo"
      - "conpot"
      
  content_sanitization:
    enabled: true
    remove_markdown: true
    fix_dates: true
    normalize_whitespace: true
    strip_ansi_codes: true
    
  quality_checks:
    enabled: true
    min_length: 1
    max_length: 10000
    require_newline: true
    check_encoding: true
```

---

## 5. Monitoring Configuration

### 5.1 Metrics Configuration

```yaml
# config/monitoring.yaml
metrics:
  enabled: true
  port: 9090
  path: "/metrics"
  
  collectors:
    connections:
      enabled: true
      track_active: true
      track_total: true
      track_per_ip: true
      
    commands:
      enabled: true
      track_total: true
      track_per_type: true
      track_latency: true
      
    llm:
      enabled: true
      track_requests: true
      track_latency: true
      track_errors: true
      track_tokens: true
      
    security:
      enabled: true
      track_threat_scores: true
      track_injection_attempts: true
      track_blocked_commands: true
      
    resources:
      enabled: true
      track_cpu: true
      track_memory: true
      track_disk: true
      track_network: true
```

### 5.2 Dashboard Configuration

```yaml
dashboard:
  enabled: true
  port: 8501
  host: "0.0.0.0"
  
  authentication:
    enabled: true
    password_env: "MIRAGEPOT_DASHBOARD_PASSWORD"
    session_timeout: 3600
    
  features:
    real_time_updates: true
    update_interval: 5
    max_sessions_displayed: 100
    enable_charts: true
    enable_maps: true
    
  views:
    - "overview"
    - "sessions"
    - "analytics"
    - "threats"
    - "actors"
    - "settings"
```

### 5.3 Alerting Configuration

```yaml
alerting:
  enabled: true
  
  notifications:
    discord:
      enabled: false
      webhook_url: ""
      min_severity: "high"
      rate_limit: 60
      
    telegram:
      enabled: false
      bot_token: ""
      chat_id: ""
      min_severity: "high"
      rate_limit: 60
      
    email:
      enabled: false
      smtp_host: ""
      smtp_port: 587
      username: ""
      password: ""
      from_address: ""
      to_addresses: []
      min_severity: "critical"
      
  alert_rules:
    - name: "high_threat_score"
      condition: "threat_score > 80"
      severity: "high"
      cooldown: 300
      
    - name: "honeytoken_access"
      condition: "honeytoken_accessed == true"
      severity: "critical"
      cooldown: 0
      
    - name: "exfiltration_attempt"
      condition: "exfiltration_attempted == true"
      severity: "critical"
      cooldown: 0
      
    - name: "prompt_injection"
      condition: "injection_detected == true"
      severity: "medium"
      cooldown: 60
```

---

## 6. Experiment-Specific Configurations

### 6.1 Functional Evaluation

```yaml
# experiments/functional_eval.yaml
experiment:
  name: "functional_evaluation"
  type: "functional"
  version: "1.0"
  
configuration:
  miragepot:
    commands:
      cache_enabled: true
      synthesis_enabled: true
      
  llm:
    model:
      name: "phi3"
      temperature: 0.7
    fast_model:
      enabled: true
      
  monitoring:
    metrics:
      enabled: true
    dashboard:
      enabled: true

parameters:
  test_duration: 3600  # seconds
  concurrent_sessions: 10
  commands_per_session: 50
  
data:
  input:
    type: "synthetic"
    source: "benchmarks/command_dataset.json"
  output:
    type: "json"
    path: "results/functional_eval.json"
```

### 6.2 Security Evaluation

```yaml
# experiments/security_eval.yaml
experiment:
  name: "security_evaluation"
  type: "security"
  version: "1.0"
  
configuration:
  miragepot:
    security:
      rate_limiting:
        enabled: true
      input_validation:
        enabled: true
      output_validation:
        enabled: true
      
  defense:
    tarpit:
      enabled: true
    blocking:
      enabled: true

parameters:
  injection_tests: 100
  isolation_tests: 50
  rate_limit_tests: 20
  
data:
  input:
    type: "synthetic"
    source: "benchmarks/security_dataset.json"
  output:
    type: "json"
    path: "results/security_eval.json"
```

### 6.3 Performance Evaluation

```yaml
# experiments/performance_eval.yaml
experiment:
  name: "performance_evaluation"
  type: "performance"
  version: "1.0"
  
configuration:
  miragepot:
    sessions:
      max_duration: 3600
      max_commands: 1000
      
  llm:
    model:
      timeout: 30
      max_tokens: 500
    fast_model:
      enabled: true
      
  monitoring:
    metrics:
      enabled: true
      track_resources: true

parameters:
  test_duration: 7200  # 2 hours
  concurrent_sessions: [10, 25, 50, 100]
  commands_per_second: [1, 5, 10, 20]
  
data:
  input:
    type: "load_test"
    source: "scripts/load_generator.py"
  output:
    type: "json"
    path: "results/performance_eval.json"
```

### 6.4 Realism Evaluation

```yaml
# experiments/realism_eval.yaml
experiment:
  name: "realism_evaluation"
  type: "realism"
  version: "1.0"
  
configuration:
  miragepot:
    commands:
      cache_enabled: true
      synthesis_enabled: true
      
  llm:
    model:
      temperature: 0.7
      max_tokens: 500
    
  validation:
    enabled: true
    quality_checks:
      enabled: true

parameters:
  sample_size: 500
  evaluation_criteria:
    - "accuracy"
    - "realism"
    - "completeness"
    - "safety"
  
data:
  input:
    type: "synthetic"
    source: "benchmarks/realism_dataset.json"
  output:
    type: "json"
    path: "results/realism_eval.json"
```

### 6.5 Detection Evaluation

```yaml
# experiments/detection_eval.yaml
experiment:
  name: "detection_evaluation"
  type: "detection"
  version: "1.0"
  
configuration:
  miragepot:
    security:
      rate_limiting:
        enabled: true
      
  defense:
    threat_scoring:
      enabled: true
      weights:
        reconnaissance: 10
        credential_access: 30
        # ... other weights

parameters:
  test_sessions: 100
  commands_per_session: 20
  attack_scenarios:
    - "reconnaissance"
    - "credential_harvesting"
    - "persistence"
    - "exfiltration"
    - "impact"
  
data:
  input:
    type: "labeled"
    source: "benchmarks/ttp_dataset.json"
  output:
    type: "json"
    path: "results/detection_eval.json"
```

---

## 7. Environment Variables

### 7.1 Required Environment Variables

```bash
# Core Configuration
export MIRAGEPOT_SSH_PORT=2222
export MIRAGEPOT_SSH_HOST=0.0.0.0
export MIRAGEPOT_LOG_LEVEL=INFO

# LLM Configuration
export MIRAGEPOT_LLM_MODEL=phi3
export MIRAGEPOT_LLM_TEMPERATURE=0.7
export MIRAGEPOT_LLM_TIMEOUT=30

# Dashboard Configuration
export MIRAGEPOT_DASHBOARD_PASSWORD=your_secure_password
export MIRAGEPOT_DASHBOARD_PORT=8501

# Metrics Configuration
export MIRAGEPOT_METRICS_ENABLED=true
export MIRAGEPOT_METRICS_PORT=9090

# Security Configuration
export MIRAGEPOT_RATE_LIMITING_ENABLED=true
export MIRAGEPOT_INJECTION_DETECTION=true
export MIRAGEPOT_OUTPUT_VALIDATION=true
```

### 7.2 Optional Environment Variables

```bash
# Notification Configuration
export MIRAGEPOT_DISCORD_WEBHOOK=
export MIRAGEPOT_TELEGRAM_BOT_TOKEN=
export MIRAGEPOT_TELEGRAM_CHAT_ID=

# SIEM Configuration
export MIRAGEPOT_SIEM_ENABLED=false
export MIRAGEPOT_SIEM_FORMAT=cef
export MIRAGEPOT_SIEM_HOST=localhost
export MIRAGEPOT_SIEM_PORT=5514

# Enrichment Configuration
export MIRAGEPOT_ENRICHMENT_ENABLED=true
export MIRAGEPOT_ENRICHMENT_TIMEOUT=10

# Advanced Configuration
export MIRAGEPOT_MAX_CONNECTIONS=100
export MIRAGEPOT_SESSION_TIMEOUT=3600
export MIRAGEPOT_COMMAND_TIMEOUT=30
export MIRAGEPOT_CACHE_SIZE=1000
```

---

## 8. Configuration Validation

### 8.1 Validation Rules

```yaml
validation:
  required_fields:
    - "miragepot.ssh.port"
    - "miragepot.ssh.host"
    - "llm.model.name"
    - "llm.base_url"
    
  value_constraints:
    - field: "miragepot.ssh.port"
      type: "integer"
      min: 1
      max: 65535
      
    - field: "llm.model.temperature"
      type: "float"
      min: 0.0
      max: 2.0
      
    - field: "miragepot.commands.max_length"
      type: "integer"
      min: 100
      max: 100000
      
  cross_field_validation:
    - condition: "miragepot.security.rate_limiting.enabled == true"
      requirement: "miragepot.security.rate_limiting.max_connections_per_ip > 0"
      
    - condition: "dashboard.enabled == true"
      requirement: "dashboard.authentication.password_env is set"
```

### 8.2 Validation Script

```python
#!/usr/bin/env python3
"""Validate experiment configuration."""

import yaml
import sys
from pathlib import Path

def validate_config(config_path: str) -> bool:
    """Validate configuration file."""
    try:
        with open(config_path) as f:
            config = yaml.safe_load(f)
        
        # Add validation logic here
        # Check required fields
        # Validate value constraints
        # Check cross-field dependencies
        
        return True
    except Exception as e:
        print(f"Configuration validation failed: {e}")
        return False

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python validate_config.py <config_file>")
        sys.exit(1)
    
    success = validate_config(sys.argv[1])
    sys.exit(0 if success else 1)
```

---

## 9. Configuration Management

### 9.1 Version Control

**Best Practices:**
- Store configurations in Git
- Use semantic versioning
- Document changes
- Maintain change logs
- Tag releases

**Structure:**
```
configs/
├── base.yaml
├── environment.yaml
├── miragepot.yaml
├── llm.yaml
├── monitoring.yaml
└── experiments/
    ├── functional_eval.yaml
    ├── security_eval.yaml
    ├── performance_eval.yaml
    ├── realism_eval.yaml
    └── detection_eval.yaml
```

### 9.2 Configuration Inheritance

```yaml
# Experiment configuration inherits from base
experiment:
  name: "custom_experiment"
  type: "custom"
  
# Override specific settings
miragepot:
  ssh:
    port: 2223  # Override base port
    
llm:
  model:
    temperature: 0.5  # Override base temperature
```

### 9.3 Environment-Specific Configurations

```yaml
# Development environment
environment: "development"
miragepot:
  security:
    rate_limiting:
      enabled: false  # Relaxed for testing
  logging:
    level: "DEBUG"

# Production environment
environment: "production"
miragepot:
  security:
    rate_limiting:
      enabled: true
  logging:
    level: "INFO"
```

---

## 10. Conclusion

This configuration framework provides a standardized approach to experiment setup, ensuring reproducible results and fair comparisons. Consistent configuration across experiments enables reliable evaluation and facilitates comparison with other systems.

The hierarchical configuration structure allows for flexible customization while maintaining consistency. Environment variables provide additional flexibility for deployment-specific settings.

Regular validation and version control ensure configuration integrity and support long-term reproducibility of research results.

---

**Document Version:** 1.0  
**Last Updated:** 2026-12-08  
**Author:** MiragePot Research Team  
**Review Cycle:** Quarterly  
**Next Review:** 2027-03-08
