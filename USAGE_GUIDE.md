# AI Security Copilot - Usage Guide

## Quick Start

### 1. Start All Services
```bash
python quick_start.py
```
This starts the AI backend, conversation interface, and dashboard.

### 2. Test CLI Interface
```bash
python start_cli.py
```
Interactive command-line interface for AI conversations.

### 3. Test Services
```bash
python test_services.py
```
Verify all services are running correctly.

## Access URLs (after starting services)

- **AI Backend API**: http://localhost:8180/docs
- **Conversation Interface**: http://localhost:8181
- **Dashboard**: http://localhost:8182

## Features

### AI Backend
- Multi-model support (OpenAI, Anthropic, local models)
- Advanced reasoning engine
- Persistent memory with semantic search

### Conversation Interface
- Multiple AI personalities
- Context-aware responses
- Memory search and retrieval

### Security Integration
- Automated tool orchestration
- AI-guided testing strategies
- Real-time vulnerability analysis

### Dashboard
- Live performance monitoring
- Security metrics visualization
- Service health tracking

## Example Usage

### CLI Conversation
```
You: Help me test a web application for SQL injection
AI: I'll help you test for SQL injection vulnerabilities...
```

### API Usage
```python
import httpx

async with httpx.AsyncClient() as client:
    response = await client.post("http://localhost:8181/sessions/create",
                               params={"user_id": "tester", "session_name": "Test"})
```

## Troubleshooting

1. **Services won't start**: Check if ports 8180, 8181, 8182 are available
2. **Import errors**: Run `python simple_fix.py` again
3. **Permission errors**: Run as administrator if needed

## Support

- Check log files for detailed error information
- Ensure all dependencies are installed
- Verify Python 3.8+ is being used
