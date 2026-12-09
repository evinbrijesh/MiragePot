# MiragePot System Architecture

**Version:** 1.0  
**Date:** 2026-12-08  
**Purpose:** Technical system description for research paper

---

## 1. System Overview

MiragePot is an AI-driven SSH honeypot that emulates a Linux shell environment without executing real commands. The system combines traditional honeypot techniques with large language model (LLM) capabilities to generate realistic responses that deceive attackers while capturing their activities.

### 1.1 Design Goals

1. **Realism:** Generate believable terminal responses that maintain attacker engagement
2. **Safety:** Ensure no real system commands are executed
3. **Observability:** Provide comprehensive logging and monitoring
4. **Scalability:** Support concurrent sessions efficiently
5. **Reproducibility:** Enable consistent evaluation and deployment

### 1.2 Key Innovations

- **Hybrid Response Engine:** Combines deterministic and AI-generated responses
- **MITRE ATT&CK Integration:** Automated TTP detection and mapping
- **Honeytoken System:** Sophisticated credential lure generation
- **Real-time Monitoring:** Integrated dashboard and metrics
- **Session Forensics:** Comprehensive logging and export capabilities

---

## 2. Architecture Components

### 2.1 SSH Transport Layer

**Component:** `miragepot/ssh_interface.py`

**Responsibilities:**
- Paramiko-based SSH server implementation
- Host key management (persistent RSA keys)
- Authentication handling (accepts any credentials)
- Channel management (session, PTY, shell requests)

**Key Features:**
- 4096-bit RSA host keys for realistic SSH fingerprints
- PTY support for interactive terminal emulation
- Persistent host keys across restarts
- Connection state tracking

**Security Considerations:**
- No real authentication - all credentials accepted
- Isolated from real SSH infrastructure
- Rate limiting at transport layer

### 2.2 Command Processing Engine

**Component:** `miragepot/commands/engine.py`

**Responsibilities:**
- Main command processing entry point
- Tiered response strategy orchestration
- Security validation and filtering
- Metrics collection and logging

**Processing Pipeline:**

```
Command Input
    ↓
Validation Layer (length, injection, format)
    ↓
Built-in Filesystem Commands (pwd, cd, ls, cat, etc.)
    ↓
Static Cache Lookup (common commands)
    ↓
Deterministic Synthesis (rule-based responses)
    ↓
LLM Fallback (Ollama/Phi-3)
    ↓
Response Validation & Sanitization
    ↓
Output to Attacker
```

**Tier Characteristics:**

| Tier | Latency | Coverage | Realism | Resource Usage |
|------|---------|----------|---------|----------------|
| Filesystem | <1ms | High | High | Minimal |
| Cache | ~1ms | Medium | High | Minimal |
| Synthesis | <1ms | Medium | Medium | Minimal |
| LLM | 1-30s | Low | Variable | High |

### 2.3 Fake Filesystem

**Component:** `miragepot/filesystem.py`, `miragepot/commands/handlers.py`

**Responsibilities:**
- In-memory filesystem simulation
- File and directory management
- Metadata tracking (permissions, ownership, timestamps)
- Path resolution and normalization

**Features:**
- Realistic file structure (root, home, system directories)
- File content management
- Permission simulation
- Directory traversal
- File creation, modification, deletion

**Security:**
- Completely isolated from real filesystem
- No disk I/O operations
- Memory-only storage
- Session-specific state

### 2.4 LLM Integration

**Component:** `miragepot/ai_interface.py`

**Responsibilities:**
- Ollama API integration
- Model selection and routing
- Prompt engineering
- Response validation and sanitization
- Error handling and fallbacks

**Key Features:**
- Multi-model support (Phi-3, fast models)
- Intelligent model routing based on command complexity
- Session-aware caching
- Response quality validation
- Graceful degradation on LLM failure

**Model Configuration:**
- Primary model: Phi-3 (balanced quality/speed)
- Fast model: Smaller models for simple commands
- Temperature: Configurable for response variety
- Timeout: Configurable for responsiveness

### 2.5 TTP Detection Engine

**Component:** `miragepot/ttp_detector.py`, `miragepot/ttp_techniques.py`

**Responsibilities:**
- MITRE ATT&CK technique detection
- Attack stage tracking
- Multi-command pattern analysis
- Confidence scoring

**Detection Capabilities:**
- 53 MITRE ATT&CK techniques
- 211 single-command patterns
- 12 multi-command chain patterns
- 9 attack stages (reconnaissance to impact)

**Attack Stages:**
1. Reconnaissance
2. Initial Access
3. Discovery
4. Credential Access
5. Lateral Movement
6. Execution
7. Persistence
8. Exfiltration
9. Impact

### 2.6 Honeytoken System

**Component:** `miragepot/honeytokens.py`

**Responsibilities:**
- Honeytoken generation and management
- Access detection
- Exfiltration attempt tracking
- Realistic credential lures

**Honeytoken Types:**
- AWS credentials
- SSH private keys
- Database passwords
- API keys
- Configuration files
- Environment variables

**Detection Mechanisms:**
- File access monitoring
- Command pattern analysis
- Exfiltration attempt detection
- Network destination tracking

### 2.7 Threat Scoring & Defense

**Component:** `miragepot/defense_module.py`

**Responsibilities:**
- Command threat assessment
- Risk scoring
- Tarpit delay calculation
- Active defense measures

**Scoring Factors:**
- Command keywords and patterns
- Historical behavior
- Attack stage progression
- Honeytoken access
- Exfiltration attempts

**Defense Mechanisms:**
- Tarpit delays (slow responses for high-threat commands)
- Connection throttling
- Session termination for extreme threats
- Alert generation for critical events

### 2.8 Monitoring & Observability

**Components:**
- `miragepot/metrics.py` - Prometheus metrics
- `dashboard/` - Streamlit web interface
- `miragepot/notifications.py` - Real-time alerts
- `miragepot/session_export.py` - Session export

**Metrics Collected:**
- Connection statistics
- Command processing metrics
- LLM performance data
- TTP detection events
- Honeytoken triggers
- Threat scores
- Resource usage

**Dashboard Features:**
- Real-time session monitoring
- Attack timeline visualization
- Threat intelligence views
- Geographic attacker mapping
- Historical analysis

### 2.9 Session Management

**Component:** `miragepot/server.py`

**Responsibilities:**
- SSH connection handling
- Session state management
- Command processing orchestration
- Logging and persistence
- Resource cleanup

**Session Lifecycle:**
1. Connection acceptance
2. Authentication (any credentials)
3. Session initialization
4. Command processing loop
5. Logging and monitoring
6. Graceful termination
7. Data persistence

---

## 3. Data Flow Architecture

### 3.1 Command Processing Flow

```
Attacker Input
    ↓
SSH Channel → Paramiko Transport
    ↓
Command Parsing & Validation
    ↓
Security Checks (injection, length, format)
    ↓
TTP Analysis & Honeytoken Check
    ↓
Response Generation (tiered approach)
    ↓
Threat Scoring & Defense
    ↓
Response Sanitization
    ↓
Output to Attacker
    ↓
Logging & Metrics
```

### 3.2 Session Data Flow

```
Session Start
    ↓
Initialize Session State
    ├── Fake filesystem
    ├── TTP tracking state
    ├── Honeytoken state
    ├── System state
    └── Metrics collectors
    ↓
Command Loop
    ├── Process command
    ├── Update state
    ├── Generate response
    └── Log activity
    ↓
Session End
    ├── Aggregate data
    ├── Export session log
    ├── Update metrics
    └── Cleanup resources
```

### 3.3 Monitoring Data Flow

```
Honeypot Events
    ↓
Metrics Collection (Prometheus)
    ↓
Dashboard Updates (Streamlit)
    ↓
Alert Generation (Notifications)
    ↓
SIEM Integration (CEF/Syslog)
    ↓
External Analysis
```

---

## 4. Security Architecture

### 4.1 Isolation Mechanisms

**Command Execution Isolation:**
- No real shell execution
- In-memory command processing only
- Fake filesystem prevents disk access
- Network requests blocked or simulated

**Process Isolation:**
- Dedicated Python process
- Container-based deployment option
- Resource limits (CPU, memory)
- Network namespace isolation

**Data Isolation:**
- Session-specific state
- No shared state between sessions
- Memory-only storage (no disk writes)
- Encrypted communication (SSH)

### 4.2 Input Validation

**Command Validation:**
- Length limits (MAX_COMMAND_LENGTH)
- Character whitelist/blacklist
- Command name validation
- Argument sanitization

**Injection Protection:**
- Prompt injection detection
- Unicode normalization
- Encoding attack prevention
- Pattern-based filtering

**Rate Limiting:**
- Per-IP connection limits
- Global connection limits
- Session duration limits
- Command frequency limits

### 4.3 Output Validation

**Response Validation:**
- AI self-reference detection
- Honeypot signature removal
- Format consistency checks
- Content sanitization

**Error Handling:**
- Graceful degradation
- Safe fallback responses
- Error logging without sensitive data
- Recovery mechanisms

---

## 5. Performance Characteristics

### 5.1 Latency Profile

**By Response Tier:**

| Tier | P50 Latency | P95 Latency | P99 Latency |
|------|-------------|-------------|-------------|
| Filesystem | <1ms | <5ms | <10ms |
| Cache | ~1ms | ~5ms | ~10ms |
| Synthesis | <1ms | <5ms | <10ms |
| LLM | 1000ms | 3000ms | 5000ms |

**Factors Affecting Latency:**
- Command complexity
- LLM model size
- System load
- Network conditions
- Cache hit rate

### 5.2 Resource Usage

**Memory:**
- Base: ~200MB
- Per session: ~5-10MB
- LLM model: ~2-4GB (Phi-3)
- Total: ~3-5GB for typical deployment

**CPU:**
- Idle: <5%
- Active: 20-50%
- LLM inference: 60-90%
- Peak: 100% (single core)

**Storage:**
- Session logs: ~10-50KB per session
- Cache: ~16KB
- System prompt: ~6KB
- Host key: ~3KB

### 5.3 Scalability

**Concurrent Sessions:**
- Supported: 50-100 sessions
- Bottleneck: LLM inference
- Scaling: Horizontal (multiple instances)
- Load balancing: Session affinity recommended

**Throughput:**
- Commands per second: 10-50 (depends on LLM)
- Sessions per hour: 100-500
- Storage growth: ~1-5GB per day

---

## 6. Deployment Architecture

### 6.1 Docker Deployment

**Full Stack:**
```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   MiragePot     │    │     Ollama      │    │   Grafana       │
│   (SSH:2222)    │◄──►│   (LLM:11434)   │    │   (UI:3000)     │
└─────────────────┘    └─────────────────┘    └─────────────────┘
         │                       │                       │
         ▼                       ▼                       ▼
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│  Streamlit      │    │   Prometheus    │    │  Alertmanager   │
│  (Dashboard)    │    │   (Metrics)     │    │   (Alerts)      │
│   (UI:8501)     │    │   (UI:9091)     │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘
```

**Simple Stack:**
- MiragePot + Ollama only
- Basic monitoring
- Manual dashboard access

### 6.2 Network Configuration

**Ports:**
- SSH: 2222 (configurable)
- Dashboard: 8501 (Streamlit)
- Metrics: 9090 (Prometheus)
- Grafana: 3000
- Prometheus UI: 9091

**Security:**
- Firewall rules for exposed ports
- VPN access for management interfaces
- SSH key authentication for admin access
- Network segmentation for isolation

### 6.3 Storage Configuration

**Data Directories:**
- `data/logs/` - Session logs
- `data/cache.json` - Command cache
- `data/system_prompt.txt` - LLM prompt
- `data/host.key` - SSH host key

**Backup Strategy:**
- Daily session log backups
- Configuration backups
- Model cache backups
- Off-site replication

---

## 7. Integration Points

### 7.1 External Systems

**Threat Intelligence:**
- OTX AlienVault integration
- abuse.ch feeds
- Custom IOC feeds
- MISP integration

**SIEM Systems:**
- Splunk (CEF format)
- Elastic (JSON format)
- QRadar (CEF format)
- Custom syslog

**Notification Systems:**
- Discord webhooks
- Telegram bots
- Email alerts
- Custom webhooks

### 7.2 API Interfaces

**REST API:**
- Session data export
- Metrics export
- Configuration management
- Health checks

**CLI Interface:**
- Session export commands
- IOC export
- Actor correlation
- System administration

---

## 8. Limitations and Constraints

### 8.1 Technical Limitations

**Protocol Support:**
- SSH only (no Telnet, FTP, HTTP)
- No UDP-based protocols
- Limited to TCP-based services

**LLM Dependencies:**
- Requires local Ollama instance
- Model availability dependent
- Resource intensive for large models
- Potential for hallucination

**State Management:**
- In-memory only (no persistence)
- Session state lost on restart
- No clustering support
- Single point of failure

### 8.2 Operational Limitations

**Resource Requirements:**
- Significant CPU for LLM inference
- Memory requirements for model loading
- Storage for session logs
- Network bandwidth for monitoring

**Setup Complexity:**
- Multiple service dependencies
- Model download requirements
- Configuration complexity
- Monitoring setup

**Scalability:**
- Single-instance design
- No built-in clustering
- Manual load balancing
- Limited horizontal scaling

### 8.3 Research Limitations

**Evaluation Constraints:**
- Requires real attacker data
- Long observation periods needed
- Ethical considerations
- Privacy concerns

**Generalizability:**
- SSH-specific design
- Limited protocol coverage
- Model-dependent behavior
- Environment-specific performance

---

## 9. Future Enhancements

### 9.1 Planned Features

**Protocol Expansion:**
- Telnet honeypot
- FTP honeypot
- HTTP honeypot
- SMTP honeypot

**Enhanced Detection:**
- Machine learning-based detection
- Anomaly detection
- Behavioral analysis
- Advanced correlation

**Cloud Integration:**
- AWS deployment templates
- Azure integration
- GCP support
- Serverless options

**Advanced AI:**
- Multiple LLM providers
- Fine-tuned models
- Response quality improvement
- Adaptive learning

### 9.2 Research Directions

**Deception Techniques:**
- Moving target defense
- Adaptive deception
- Multi-layer honeypots
- Deception chains

**Threat Intelligence:**
- Automated IOC extraction
- Real-time correlation
- Predictive analysis
- Threat hunting integration

**Evaluation Methods:**
- Standardized benchmarks
- Comparative studies
- Longitudinal analysis
- Cross-platform evaluation

---

## 10. Conclusion

MiragePot represents a sophisticated approach to SSH honeypot design, combining traditional deception techniques with modern AI capabilities. The architecture prioritizes safety, realism, and observability while maintaining research-grade evaluation capabilities.

The hybrid response engine provides an optimal balance between performance and realism, while the comprehensive monitoring and threat intelligence capabilities make it valuable for both research and operational security.

The system's modular design enables future extensions and improvements, while its open-source nature facilitates community contributions and reproducible research.

---

**Document Version:** 1.0  
**Last Updated:** 2026-12-08  
**Author:** MiragePot Research Team  
**License:** MIT
