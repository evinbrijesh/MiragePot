# MiragePot Repository Audit Report

**Audit Date:** 2026-12-08  
**Repository:** https://github.com/evinbrijesh/MiragePot  
**Commit:** 029fd0f  
**Python Version:** 3.10+  
**Package Version:** 0.1.0

---

## 1. Executive Summary

MiragePot is an AI-driven SSH honeypot that simulates a Linux terminal environment using a hybrid architecture combining deterministic command processing with LLM-generated responses. The system is designed for cybersecurity research, threat intelligence gathering, and attacker behavior analysis.

**Key Characteristics:**
- **Architecture:** Modular Python package with clear separation of concerns
- **Maturity:** Alpha stage (v0.1.0) with comprehensive test coverage
- **Deployment:** Docker-first with full monitoring stack (Grafana, Prometheus)
- **AI Integration:** Local LLM (Phi-3 via Ollama) for realistic response generation
- **Security:** Multiple layers of isolation and safety mechanisms

---

## 2. Repository Structure

```
MiragePot/
├── miragepot/              # Core honeypot package (17,738 LOC)
│   ├── server.py           # SSH server orchestration (1,299 lines)
│   ├── ssh_interface.py    # Paramiko transport layer (536 lines)
│   ├── commands/           # Hybrid command engine (11 modules)
│   │   ├── engine.py       # Main command processing entry point
│   │   ├── dispatch.py     # Built-in command routing
│   │   ├── handlers.py     # Command implementations
│   │   ├── session_state.py # Session state management
│   │   ├── validation.py   # Input validation & injection detection
│   │   ├── cache.py        # Response cache
│   │   ├── synthesis.py    # Deterministic response synthesis
│   │   ├── downloads.py    # Download attempt capture
│   │   ├── interactive.py  # Interactive command handling
│   │   ├── paths.py        # Path utilities
│   │   ├── constants.py    # Constants & configuration
│   │   └── fake_content.py # Fake filesystem content
│   ├── ai_interface.py     # Ollama/LLM integration (1,036 lines)
│   ├── defense_module.py   # Threat scoring & tarpit (thin module)
│   ├── ttp_detector.py     # MITRE ATT&CK detection (341 lines)
│   ├── ttp_techniques.py   # TTP pattern data (2,045 lines)
│   ├── honeytokens.py      # Honeytoken generation & detection
│   ├── filesystem.py       # Virtual filesystem operations
│   ├── system_state.py     # Simulated system state (795 lines)
│   ├── tty_handler.py      # TTY/line editing (649 lines)
│   ├── response_validator.py # LLM response validation
│   ├── download_capture.py # Download attempt capture
│   ├── rate_limiter.py     # Connection rate limiting
│   ├── metrics.py          # Prometheus metrics (20KB)
│   ├── session_export.py   # Session export (CEF, syslog, JSON)
│   ├── siem_export.py      # SIEM integration
│   ├── actor_correlation.py # Attacker clustering
│   ├── enrichment.py       # IP enrichment
│   ├── ioc_export.py       # IOC export (MISP/CSV)
│   ├── notifications.py    # Real-time alerts (Discord/Telegram)
│   ├── config.py           # Configuration management
│   ├── victim_state.py     # Victim state tracking
│   └── __main__.py         # CLI entry point
├── dashboard/              # Streamlit web dashboard
├── data/                   # Data directory
│   ├── cache.json          # Cached command responses
│   ├── system_prompt.txt   # LLM system prompt
│   └── logs/               # Session logs (JSON)
├── tests/                  # Test suite (18 test files)
├── docs/                   # Documentation
│   ├── info/               # Technical documentation
│   │   ├── architecture.md # Detailed architecture docs
│   │   ├── EVALUATION_PLAN.md # Evaluation methodology
│   │   ├── EVASION_TESTING.md # Evasion testing guide
│   │   └── ...
│   └── paper_t&f/          # Taylor & Francis resources
├── docker/                 # Docker deployment
├── scripts/                # Utility scripts
└── research_artifacts/     # Paper artifacts (this directory)
```

---

## 3. Architecture Analysis

### 3.1 Data Flow

```
SSH Connection → Authentication → Command Parsing → Response Generation → Logging/Monitoring
     ↓              ↓              ↓              ↓              ↓
  Paramiko      Accept Any    Hybrid Engine   Fake FS/Cache/   JSON Logs
  Transport     Credentials   (fs→cache→     Synthesis/LLM    Prometheus
                                synth→LLM)                    Grafana
```

### 3.2 Command Processing Pipeline

The `handle_command()` function in `commands/engine.py` implements a tiered response strategy:

1. **Validation Layer** (`validation.py`)
   - Command length limits (MAX_COMMAND_LENGTH)
   - Prompt injection detection
   - Command name validation

2. **Built-in Filesystem Commands** (`dispatch.py`, `handlers.py`)
   - `pwd`, `cd`, `mkdir`, `ls`, `touch`, `cat`, `rm`, `echo`
   - Operates on in-memory fake filesystem
   - Fastest tier (<1ms)

3. **Cache Lookup** (`cache.py`)
   - Static responses from `cache.json`
   - Common commands: `whoami`, `uname -a`, `id`
   - Fast tier (~1ms)

4. **Deterministic Synthesis** (`synthesis.py`)
   - Rule-based response generation for mechanically-derivable commands
   - Sub-millisecond latency
   - No hallucination risk

5. **LLM Fallback** (`ai_interface.py`)
   - Ollama/Phi-3 integration
   - Dynamic response generation
   - Slowest tier (1-30s depending on model/load)

### 3.3 Security Architecture

**Isolation Mechanisms:**
- All commands execute in-memory only (no real shell execution)
- Fake filesystem prevents real file system access
- Command validation prevents injection attacks
- Rate limiting prevents resource exhaustion
- Prompt injection detection blocks LLM manipulation

**Safety Features:**
- `MAX_COMMAND_LENGTH` enforcement
- Response validation (`response_validator.py`)
- LLM output sanitization
- Honeytoken detection for credential theft attempts
- Threat scoring with tarpit delays

---

## 4. Technology Stack

### 4.1 Core Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| paramiko | >=4.0.0,<5.0.0 | SSH server implementation |
| ollama | >=0.1.0,<1.0.0 | LLM integration |
| streamlit | >=1.30.0,<2.0.0 | Web dashboard |
| prometheus-client | >=0.19.0,<1.0.0 | Metrics export |
| pandas | >=2.0.0,<3.0.0 | Data analysis |
| plotly | >=5.18.0,<6.0.0 | Visualizations |
| python-dotenv | >=1.0.0,<2.0.0 | Configuration |
| requests | >=2.31.0,<3.0.0 | HTTP requests |
| colorama | >=0.4.6,<1.0.0 | Terminal colors |

### 4.2 Python Version

- **Minimum:** Python 3.10
- **Supported:** 3.10, 3.11, 3.12, 3.13
- **Type Hints:** Full typing support with mypy

### 4.3 Development Dependencies

- pytest, pytest-cov, pytest-asyncio
- black (code formatting)
- ruff (linting)
- mypy (type checking)
- pre-commit hooks

---

## 5. Feature Analysis

### 5.1 Implemented and Tested Features

| Feature | Status | Evidence |
|---------|--------|----------|
| SSH honeypot server | ✅ Production | `server.py`, `ssh_interface.py` |
| Fake filesystem | ✅ Production | `commands/handlers.py`, `filesystem.py` |
| Hybrid command processing | ✅ Production | `commands/engine.py` |
| LLM integration | ✅ Production | `ai_interface.py` |
| MITRE ATT&CK detection | ✅ Production | `ttp_detector.py`, `ttp_techniques.py` |
| Honeytokens | ✅ Production | `honeytokens.py` |
| Threat scoring | ✅ Production | `defense_module.py` |
| Tarpit delays | ✅ Production | `defense_module.py` |
| Session logging | ✅ Production | `server.py` |
| Streamlit dashboard | ✅ Production | `dashboard/` |
| Prometheus metrics | ✅ Production | `metrics.py` |
| Rate limiting | ✅ Production | `rate_limiter.py` |
| Prompt injection protection | ✅ Production | `validation.py`, `response_validator.py` |
| Download capture | ✅ Production | `download_capture.py` |
| SIEM export | ✅ Production | `siem_export.py` |
| IOC export | ✅ Production | `ioc_export.py` |
| Actor correlation | ✅ Production | `actor_correlation.py` |
| IP enrichment | ✅ Production | `enrichment.py` |
| Notifications | ✅ Production | `notifications.py` |
| Session export | ✅ Production | `session_export.py` |

### 5.2 Implemented but Weakly Tested Features

| Feature | Status | Notes |
|---------|--------|-------|
| LLM response quality | ⚠️ Partial | Depends on model, needs evaluation |
| Realism of responses | ⚠️ Partial | Needs evasion testing |
| Performance under load | ⚠️ Partial | Needs benchmarking |
| Multi-session isolation | ⚠️ Partial | Some shared state possible |

### 5.3 Documented but Unimplemented Features

| Feature | Status | Notes |
|---------|--------|-------|
| Real-time threat intel feeds | 📋 Planned | IOC correlation with public feeds |
| Advanced ML-based detection | 📋 Planned | Beyond regex patterns |
| Distributed deployment | 📋 Planned | Multi-node honeypot network |
| Web interface for management | 📋 Planned | Beyond dashboard |

### 5.4 Proposed Future Work

- **Enhanced LLM Integration:** Support for multiple LLM providers, fine-tuning
-improved response caching strategies
- **Advanced Evasion Resistance:** Better timing attack mitigation
- **Machine Learning Detection:** Anomaly detection for novel attack patterns
- **Cloud Integration:** AWS/Azure/GCP honeypot deployment
- **Protocol Support:** Beyond SSH (Telnet, FTP, HTTP)

---

## 6. Testing Infrastructure

### 6.1 Test Coverage

- **Total Test Files:** 18
- **Test Framework:** pytest
- **Coverage:** pytest-cov configured
- **Test Categories:**
  - Unit tests for individual modules
  - Integration tests for command processing
  - Session isolation tests
  - TTP detection tests
  - Response validation tests

### 6.2 Test Execution

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=miragepot --cov-report=html

# Run specific test file
pytest tests/test_ttp_detector.py -v
```

### 6.3 Code Quality

- **Formatting:** black (88 char line length)
- **Linting:** ruff with comprehensive rules
- **Type Checking:** mypy with strict settings
- **Pre-commit:** Automated checks

---

## 7. Deployment Architecture

### 7.1 Docker Deployment

**Full Stack (Recommended):**
- MiragePot honeypot
- Ollama LLM server
- Streamlit dashboard
- Prometheus metrics
- Grafana dashboards
- Alertmanager

**Simple Stack:**
- MiragePot honeypot
- Ollama LLM server
- Basic monitoring

### 7.2 Configuration

**Environment Variables:**
- `MIRAGEPOT_SSH_PORT` - SSH listening port (default: 2222)
- `MIRAGEPOT_SSH_HOST` - SSH bind address (default: 0.0.0.0)
- `MIRAGEPOT_LLM_MODEL` - LLM model name (default: phi3)
- `MIRAGEPOT_LLM_TEMPERATURE` - LLM temperature (default: 0.7)
- `MIRAGEPOT_LOG_LEVEL` - Logging level (default: INFO)
- `MIRAGEPOT_DASHBOARD_PASSWORD` - Dashboard auth password

### 7.3 Data Storage

- **Session Logs:** `data/logs/session_<id>.json`
- **Live Sessions:** `data/logs/live_sessions.json`
- **Cache:** `data/cache.json`
- **Host Key:** `data/host.key`
- **System Prompt:** `data/system_prompt.txt`

---

## 8. Security Assessment

### 8.1 Strengths

✅ **Complete Isolation:** No real command execution  
✅ **Input Validation:** Comprehensive command validation  
✅ **Prompt Injection Protection:** Multiple detection layers  
✅ **Rate Limiting:** Per-IP and global connection limits  
✅ **Response Validation:** LLM output sanitization  
✅ **Audit Logging:** Comprehensive session logging  
✅ **Type Safety:** Full type hints with mypy  

### 8.2 Potential Concerns

⚠️ **LLM Dependency:** Requires local Ollama instance  
⚠️ **Resource Usage:** LLM queries can be CPU-intensive  
⚠️ **Single Point of Failure:** No built-in redundancy  
⚠️ **Limited Protocol Support:** SSH only (no Telnet/FTP)  

### 8.3 Recommendations

1. **Deployment:** Run in isolated VM or network segment
2. **Monitoring:** Use provided Grafana dashboards
3. **Backup:** Regular session log backups
4. **Updates:** Keep dependencies updated
5. **Testing:** Regular evasion testing

---

## 9. Code Quality Metrics

### 9.1 Code Statistics

- **Total Python Files:** 30+ files
- **Total Lines of Code:** ~17,738 lines
- **Average File Size:** ~591 lines
- **Largest Files:**
  - `ttp_techniques.py`: 2,045 lines (pattern data)
  - `server.py`: 1,299 lines (orchestration)
  - `ai_interface.py`: 1,036 lines (LLM integration)

### 9.2 Code Organization

- **Modularity:** High - clear separation of concerns
- **Coupling:** Low - modules interact through well-defined interfaces
- **Cohesion:** High - related functionality grouped together
- **Documentation:** Comprehensive docstrings and comments

### 9.3 Technical Debt

- **TODOs/FIXMEs:** Minimal
- **Deprecated Code:** Cleaned up in recent commits
- **Compatibility Shims:** `command_handler.py` maintained for backward compatibility

---

## 10. Research Contributions

### 10.1 Novel Aspects

1. **Hybrid Response Engine:** Combines deterministic and AI-generated responses
2. **MITRE ATT&CK Integration:** Automated TTP detection and mapping
3. **Honeytoken System:** Sophisticated credential lure generation
4. **Real-time Monitoring:** Integrated dashboard and metrics
5. **Session Forensics:** Comprehensive logging and export capabilities

### 10.2 Technical Innovations

- **Tiered Response Strategy:** Optimizes for both speed and realism
- **Prompt Injection Defense:** Multi-layer protection against LLM manipulation
- **Threat Scoring:** Quantitative risk assessment for commands
- **Tarpit Delays:** Active defense through response timing
- **Actor Correlation:** Clustering of related attack sessions

### 10.3 Research Value

- **Threat Intelligence:** Captures real attacker behavior
- **Detection Research:** Provides labeled attack data for ML training
- **Deception Technology:** Advances honeypot realism
- **Reproducibility:** Open-source with comprehensive documentation

---

## 11. Limitations and Constraints

### 11.1 Technical Limitations

- **SSH Only:** No support for other protocols (Telnet, FTP, HTTP)
- **Single Model:** Currently supports Ollama models only
- **In-Memory State:** Session state lost on restart
- **No Persistence:** No database backend for long-term storage

### 11.2 Operational Limitations

- **Resource Intensive:** LLM queries require significant CPU/RAM
- **Setup Complexity:** Requires Ollama + model download
- **Network Dependencies:** IP enrichment requires internet access
- **Scaling:** Single-instance design (no clustering)

### 11.3 Research Limitations

- **Synthetic Data:** Sample data is generated, not real attacks
- **Limited Evaluation:** Needs real-world deployment data
- **Model Dependence:** Response quality depends on LLM choice
- **Short Observation:** Limited long-term attacker behavior data

---

## 12. Recommendations for Paper

### 12.1 Paper Focus Areas

1. **Architecture Design:** Hybrid response engine and security model
2. **MITRE ATT&CK Integration:** TTP detection methodology
3. **Evaluation Framework:** Reproducible evaluation protocol
4. **Threat Intelligence:** Session analysis and IOC extraction
5. **Comparison:** Benchmarking against existing honeypots

### 12.2 Required Experiments

1. **Evasion Testing:** Fingerprinting resistance evaluation
2. **Detection Accuracy:** TTP detection precision/recall
3. **Performance Benchmarking:** Latency and resource usage
4. **Real-world Deployment:** Live attacker data collection
5. **Comparative Analysis:** vs Cowrie, Dionaea, etc.

### 12.3 Paper Structure

1. **Introduction:** Motivation and contributions
2. **Related Work:** Existing honeypot research
3. **System Design:** Architecture and implementation
4. **Evaluation:** Methodology and results
5. **Discussion:** Limitations and future work
6. **Conclusion:** Summary and impact

---

## 13. Conclusion

MiragePot represents a sophisticated approach to SSH honeypot design, combining traditional deception techniques with modern AI capabilities. The codebase demonstrates high quality engineering practices, comprehensive testing, and thoughtful security design.

**Key Strengths:**
- Well-architected modular design
- Comprehensive security measures
- Extensive testing coverage
- Clear documentation
- Research-ready evaluation framework

**Areas for Improvement:**
- Real-world evaluation data needed
- Performance optimization opportunities
- Extended protocol support
- Enhanced ML-based detection

The repository is well-positioned for academic publication with the existing evaluation plan and research artifacts infrastructure.
