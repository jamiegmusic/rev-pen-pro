# 🔐 ProPentestKit AI Security Copilot

## Overview

A revolutionary AI-powered security testing platform that combines advanced reasoning, persistent memory, and comprehensive penetration testing capabilities. This elite security copilot provides:

- **10/10 Intelligence**: Multi-model AI backend supporting OpenAI, Anthropic, Ollama, and local models
- **Persistent Memory**: Context-aware conversations with semantic search
- **Advanced Reasoning**: Security-focused analysis with threat modeling and risk assessment
- **Tool Integration**: Automated orchestration of security testing tools
- **Real-time Dashboard**: Live monitoring and operational intelligence

## 🚀 Quick Start

### 1. Install Dependencies

```bash
pip install fastapi uvicorn openai anthropic transformers sentence-transformers
pip install httpx aiohttp pandas plotly psutil
pip install torch torchvision  # For local models (optional)
pip install ollama-python     # For Ollama support (optional)
```

### 2. Set API Keys (Optional)

```bash
# For OpenAI support
export OPENAI_API_KEY="your_openai_key"

# For Anthropic support
export ANTHROPIC_API_KEY="your_anthropic_key"
```

### 3. Start the AI Security Copilot

```bash
python start_ai_security_copilot.py
```

This will:
- Start all services (AI Backend, Conversation Interface, Dashboard)
- Run comprehensive tests
- Provide access URLs for all components

## 🏗️ Architecture

### Core Components

1. **AI Backend Service** (`ai_backend_service.py`)
   - Multi-model support (OpenAI, Anthropic, Ollama, Local)
   - Advanced reasoning engine with security patterns
   - Persistent memory with embeddings
   - RESTful API with WebSocket support

2. **Conversation Interface** (`ai_conversation_interface.py`)
   - Persistent memory across sessions
   - Multiple AI personalities (Security Expert, Pentester, Analyst, etc.)
   - Context-aware responses
   - Memory search and retrieval

3. **Security Integration** (`ai_pentest_integration.py`)
   - Automated tool orchestration
   - AI-guided testing strategies
   - Real-time vulnerability analysis
   - Adaptive tool selection

4. **Real-time Dashboard** (`ai_dashboard.py`)
   - Live performance monitoring
   - Security metrics visualization
   - Service health tracking
   - Operational intelligence

## 🎯 Key Features

### AI-Powered Security Analysis
- **Vulnerability Assessment**: Automated analysis with AI insights
- **Threat Modeling**: STRIDE methodology with MITRE ATT&CK mapping
- **Risk Assessment**: CVSS scoring with business impact analysis
- **Compliance Checking**: PCI DSS, HIPAA, GDPR, SOC 2 validation

### Advanced Reasoning Capabilities
- **Multi-step Analysis**: Deep logical reasoning chains
- **Context Integration**: Historical knowledge application
- **Creative Problem-Solving**: Novel vulnerability discovery
- **Strategic Planning**: Long-term security roadmaps

### Persistent Memory System
- **Semantic Search**: Vector-based similarity matching
- **Context Preservation**: Multi-session memory retention
- **Learning Adaptation**: Continuous knowledge improvement
- **Smart Retrieval**: Relevance-based memory recall

### Tool Integration
- **Automated Orchestration**: nmap, nuclei, gobuster, nikto, sqlmap
- **AI-Guided Selection**: Context-aware tool choosing
- **Real-time Analysis**: Live result interpretation
- **False Positive Filtering**: AI-powered accuracy improvement

## 🔧 Configuration

### AI Model Configuration

Edit the configuration in each service file:

```python
# AI Backend Service Configuration
config = AIBackendConfig(
    preferred_models=[
        "claude-3-sonnet-20240229",  # Anthropic
        "gpt-4-turbo-preview",       # OpenAI
        "llama3:70b",                # Ollama
        "mixtral:8x7b"               # Ollama
    ],
    openai_api_key=os.getenv("OPENAI_API_KEY"),
    anthropic_api_key=os.getenv("ANTHROPIC_API_KEY"),
    host="localhost",
    port=8180
)
```

### Security Tool Configuration

Modify tool parameters in `ai_pentest_integration.py`:

```python
# Default tool parameters
defaults = {
    "nmap": {"scan_type": "-sS", "timing": "-T3", "ports": "1-65535"},
    "nuclei": {"severity": "medium,high,critical", "threads": "10"},
    "gobuster": {"wordlist": "/usr/share/wordlists/dirb/common.txt", "threads": "10"}
}
```

## 📖 Usage Examples

### 1. Command Line Interface

```bash
# Start CLI conversation
python ai_conversation_interface.py cli
```

Example conversation:
```
You: I need to test a web application for SQL injection vulnerabilities

AI: I'll help you test for SQL injection vulnerabilities. Here's a comprehensive approach:

1. **Automated Scanning**:
   - Use SQLMap for automated detection
   - Configure with appropriate risk/level settings
   - Test all injectable parameters

2. **Manual Testing**:
   - Single quote injection (')
   - Boolean-based blind injection
   - Time-based blind injection
   - Union-based injection

Would you like me to start an automated scan or guide you through manual testing?
```

### 2. API Usage

```python
import httpx

# Start a conversation session
async with httpx.AsyncClient() as client:
    # Create session
    response = await client.post("http://localhost:8181/sessions/create",
                               params={"user_id": "pentester1", "session_name": "Web App Test"})
    session = response.json()

    # Send message
    response = await client.post(f"http://localhost:8181/sessions/{session['session_id']}/messages",
                               params={"message": "Analyze this nmap scan: 80/tcp open http"})
    ai_response = response.json()
    print(ai_response['content'])
```

### 3. Security Analysis

```python
# Automated penetration testing
from ai_pentest_integration import SecurityToolOrchestrator

orchestrator = SecurityToolOrchestrator()

# Run AI-guided pentest
result = await orchestrator.orchestrate_pentest(
    target="example.com",
    strategy="ai_adaptive"  # AI chooses optimal tools
)

print(f"Vulnerabilities found: {len(result['vulnerabilities'])}")
print(f"AI recommendations: {result['recommendations']}")
```

### 4. Dashboard Monitoring

Access the real-time dashboard at `http://localhost:8182`:

- **System Performance**: CPU, memory, disk usage
- **Security Metrics**: Vulnerability counts, AI confidence
- **AI Performance**: Response times, accuracy scores
- **Service Health**: All component status

## 🧠 AI Personalities

The system includes specialized AI personalities:

### Security Expert (Default)
- **Focus**: Comprehensive security guidance
- **Style**: Professional, technical
- **Use Case**: General security consulting

### Penetration Tester
- **Focus**: Hands-on testing and exploitation
- **Style**: Practical, results-driven
- **Use Case**: Active security testing

### Security Analyst
- **Focus**: Threat detection and incident response
- **Style**: Analytical, investigation-focused
- **Use Case**: SOC operations and forensics

### Security Consultant
- **Focus**: Strategic security planning
- **Style**: Business-aligned, risk-focused
- **Use Case**: Executive guidance and compliance

### Ethical Hacker
- **Focus**: Creative vulnerability research
- **Style**: Innovative, boundary-pushing
- **Use Case**: Bug bounty and research

## 🔍 Advanced Features

### Memory Search

```python
# Search conversation history
results = await interface.search_memory(
    session_id="session123",
    query="SQL injection",
    limit=10
)
```

### Custom Reasoning

```python
# Use specialized reasoning
response = await ai_client.post("/reasoning", json={
    "problem": "Analyze this vulnerability",
    "context": {"scan_data": vulnerability_data},
    "reasoning_type": "vulnerability_analysis",
    "max_depth": 5
})
```

### Export Conversations

```python
# Export as Markdown
export_data = await interface.export_conversation(
    session_id="session123",
    format="markdown"
)
```

## 🛠️ Troubleshooting

### Common Issues

1. **Service Won't Start**
   ```bash
   # Check dependencies
   pip list | grep -E "(fastapi|openai|anthropic)"

   # Check ports
   netstat -tulpn | grep -E "(8180|8181|8182)"
   ```

2. **AI Models Not Available**
   ```bash
   # Check API keys
   echo $OPENAI_API_KEY
   echo $ANTHROPIC_API_KEY

   # Test connectivity
   curl -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com/v1/models
   ```

3. **Memory Issues**
   ```bash
   # Check database
   sqlite3 conversation_memory.db ".tables"

   # Reset if needed
   rm conversation_memory.db dashboard_metrics.db
   ```

### Log Analysis

Check log files for detailed error information:
- `ai_copilot_startup.log`: Startup and service logs
- Individual service logs in stdout/stderr

### Performance Tuning

1. **AI Response Speed**: Adjust temperature and max_tokens
2. **Memory Usage**: Configure embedding model size
3. **Tool Execution**: Modify timeout and thread settings

## 📊 Monitoring and Metrics

### Key Metrics Tracked

- **System Performance**: CPU, memory, disk, network
- **Security Metrics**: Vulnerabilities by severity, scan success rate
- **AI Performance**: Response time, confidence scores, accuracy
- **Operational Metrics**: Active sessions, tool executions

### Alerts and Notifications

The system automatically monitors for:
- High vulnerability counts
- AI confidence drops
- Service failures
- Resource exhaustion

## 🔒 Security Considerations

### Data Protection
- All conversations stored locally in SQLite
- API keys loaded from environment variables
- No sensitive data logged in plain text

### Network Security
- Services bind to localhost by default
- CORS configured for web interfaces
- HTTPS support available for production

### Access Control
- Session-based isolation
- User context tracking
- Audit logging for all operations

## 🚀 Deployment Options

### Development Mode
```bash
python start_ai_security_copilot.py
```

### Production Mode
```bash
# Use environment variables for configuration
export AI_BACKEND_HOST=0.0.0.0
export AI_BACKEND_PORT=8180

# Start with production settings
uvicorn ai_backend_service:app --host 0.0.0.0 --port 8180 --workers 4
```

### Docker Deployment
```dockerfile
FROM python:3.11-slim
COPY . /app
WORKDIR /app
RUN pip install -r requirements.txt
CMD ["python", "start_ai_security_copilot.py"]
```

## 🤝 Contributing

### Development Setup
1. Fork the repository
2. Create a virtual environment
3. Install development dependencies
4. Run tests before submitting PRs

### Adding New Tools
1. Implement tool in `ai_pentest_integration.py`
2. Add parsing logic for tool output
3. Update AI reasoning patterns
4. Add tests and documentation

### Extending AI Capabilities
1. Add new reasoning patterns
2. Implement custom personalities
3. Enhance memory management
4. Improve visualization components

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

For support and questions:
1. Check the troubleshooting section
2. Review log files for errors
3. Test with the startup script
4. Create an issue with detailed information

## 🎉 Acknowledgments

- OpenAI for GPT models
- Anthropic for Claude models
- Ollama for local model support
- The open-source security community

---

**Ready to revolutionize your security testing with AI? Start your journey now!** 🚀