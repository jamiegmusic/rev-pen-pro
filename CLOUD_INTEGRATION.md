# ☁️ ProPentestKit Google Cloud Integration

Transform your local penetration testing toolkit into a scalable cloud-powered security testing platform.

## 🎯 What This Integration Gives You

### 🚀 **Scalability**
- Spin up multiple agents simultaneously
- Handle large-scale security assessments  
- Auto-scale based on scan queue

### 🧠 **Centralized Intelligence**
- Store all findings in Cloud SQL PostgreSQL
- Centralized logging with Cloud Logging
- Share results across team members

### 💾 **Persistent Storage**
- Backup scan results to Cloud Storage
- Store cloned application artifacts
- Retain historical data with lifecycle policies

### 🛡️ **Isolation & Security**
- Run risky scans isolated from your local machine
- Use Google Cloud's security infrastructure
- Separate environments (dev/staging/prod)

---

## 🏗️ Architecture Overview

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Local CLI     │    │   Cloud Run     │    │  Cloud Storage  │
│  (Command)      │───▶│   (Agents)      │───▶│   (Results)     │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                                │
                                ▼
                       ┌─────────────────┐
                       │   Cloud SQL     │
                       │ (PostgreSQL)    │
                       └─────────────────┘
```

### Components

| Component | Local | Cloud (GCP) | Purpose |
|-----------|-------|-------------|---------|
| **Agent Execution** | Python scripts | Cloud Run instances | Scalable pentest agents |
| **Database** | SQLite | Cloud SQL PostgreSQL | Centralized findings storage |
| **File Storage** | Local filesystem | Cloud Storage buckets | Artifacts & reports |
| **Coordination** | Local queue | Pub/Sub + Cloud Functions | Distributed task management |
| **Monitoring** | Local logs | Cloud Logging + Monitoring | Centralized observability |
| **Interface** | Flask dashboard | Cloud Run web app | Team collaboration |

---

## 🚀 Quick Start

### 1. Prerequisites

```powershell
# Install Google Cloud SDK
winget install Google.CloudSDK

# Authenticate
gcloud auth login
gcloud config set project YOUR_PROJECT_ID

# Set up application default credentials
gcloud auth application-default login
```

### 2. Enable Required APIs

**⚠️ Billing must be enabled first!**

```powershell
gcloud services enable `
  compute.googleapis.com `
  sqladmin.googleapis.com `
  storage.googleapis.com `
  cloudfunctions.googleapis.com `
  logging.googleapis.com `
  monitoring.googleapis.com
```

### 3. Install Dependencies

```powershell
# Run the setup script
.\setup_cloud_integration.ps1

# Or install manually
pip install google-cloud-storage cloud-sql-python-connector google-cloud-logging google-auth psycopg2-binary flask
```

### 4. Test Integration

```powershell
# Test the integration
python test_gcp_integration.py

# Test cloud agent locally
python cloud_pentest_agent.py --target example.com --scan-types nmap nuclei
```

### 5. Deploy to Cloud

```powershell
# Deploy everything to Google Cloud
.\scripts\deploy_to_cloud.ps1 -ProjectId "your-project-id" -Environment "prod"
```

---

## 📖 Detailed Setup Guide

### Step 1: Google Cloud Project Setup

1. **Create or select a project**
   ```powershell
   gcloud projects create propentestkit-PROJECT_ID --name="ProPentestKit"
   gcloud config set project propentestkit-PROJECT_ID
   ```

2. **Enable billing** (required for all services)
   - Go to: https://console.cloud.google.com/billing
   - Link billing account to your project

3. **Enable APIs**
   ```powershell
   gcloud services enable compute.googleapis.com
   gcloud services enable sqladmin.googleapis.com  
   gcloud services enable storage.googleapis.com
   gcloud services enable cloudfunctions.googleapis.com
   gcloud services enable logging.googleapis.com
   ```

### Step 2: Cloud Storage Setup

1. **Create storage bucket**
   ```powershell
   gsutil mb -l europe-west2 gs://propentestkit-artifacts-prod
   ```

2. **Set lifecycle policy**
   ```powershell
   # Automatically delete files older than 90 days
   gsutil lifecycle set lifecycle.json gs://propentestkit-artifacts-prod
   ```

### Step 3: Cloud SQL Setup

1. **Create PostgreSQL instance**
   ```powershell
   gcloud sql instances create pentest-db-prod `
     --database-version=POSTGRES_15 `
     --tier=db-f1-micro `
     --region=europe-west2 `
     --storage-type=SSD `
     --storage-size=10GB `
     --backup `
     --backup-start-time=03:00
   ```

2. **Create database and user**
   ```powershell
   gcloud sql databases create pentestkit --instance=pentest-db-prod
   gcloud sql users set-password postgres --instance=pentest-db-prod --password=SECURE_PASSWORD
   ```

3. **Get connection details**
   ```powershell
   gcloud sql instances describe pentest-db-prod --format="value(connectionName)"
   ```

### Step 4: Environment Configuration

1. **Create `.env` file**
   ```env
   # Google Cloud Configuration
   GCP_PROJECT_ID=your-project-id
   CLOUDSQL_CONNECTION_NAME=your-project:region:instance-name
   CLOUDSQL_PASSWORD=your-secure-password
   
   # Environment
   ENVIRONMENT=production
   
   # API Keys (optional)
   OPENAI_API_KEY=your-openai-key
   SHODAN_API_KEY=your-shodan-key
   ```

2. **Update configuration files**
   - Edit `config/gcp_config.yaml` with your project details
   - Update `config/agent_config.yaml` cloud settings

---

## 🎮 Usage Examples

### Local Cloud Agent (Development)

```powershell
# Start agent daemon (processes queue continuously)
python cloud_pentest_agent.py --daemon

# Queue single scan
python cloud_pentest_agent.py --target example.com --scan-types nmap nuclei gobuster

# Queue high-priority scan
python cloud_pentest_agent.py --target critical-target.com --priority 10 --scan-types nmap nuclei deep_analysis ai_analysis
```

### Cloud Dashboard

```powershell
# Start web dashboard
python cloud_dashboard.py

# Access at: http://localhost:8080
```

### Scaling Operations

```powershell
# Deploy to Cloud Run
gcloud run deploy pentest-agent --source . --region europe-west2

# Scale up instances
gcloud run services update pentest-agent --max-instances 20 --region europe-west2

# View logs
gcloud run logs tail pentest-agent --region europe-west2
```

---

## 🔧 Configuration Reference

### GCP Configuration (`config/gcp_config.yaml`)

```yaml
google_cloud:
  project_id: "your-project-id"
  region: "europe-west2"
  
  storage:
    bucket_name: "propentestkit-artifacts"
    locations:
      scan_results: "scan-results/"
      cloned_apps: "cloned-apps/"
      reports: "reports/"
      logs: "logs/"
  
  database:
    instance_name: "pentest-db"
    database_name: "pentestkit"
    username: "postgres"
    connection_name: "project:region:instance"
  
  cloud_run:
    service_name: "pentest-agent"
    memory: "2Gi"
    cpu: "1000m"
    max_instances: 10
```

### Agent Configuration (`config/agent_config.yaml`)

```yaml
cloud:
  enabled: true
  provider: "gcp"
  
  storage:
    enabled: true
    backup_scan_results: true
    backup_reports: true
    retention_days: 90
  
  scaling:
    enabled: true
    auto_scale: true
    min_instances: 1
    max_instances: 10
    scale_up_threshold: 5
```

---

## 📊 Monitoring & Observability

### Cloud Logging

View logs in real-time:
```powershell
# View application logs
gcloud logs tail projects/YOUR_PROJECT/logs/propentestkit-logs

# View Cloud Run logs  
gcloud run logs tail pentest-agent --region europe-west2

# View SQL audit logs
gcloud logs tail projects/YOUR_PROJECT/logs/cloudsql.googleapis.com
```

### Cloud Monitoring

Set up alerts:
```powershell
# Create alert policy for high vulnerability count
gcloud alpha monitoring policies create --policy-from-file=alert-policy.yaml

# Monitor Cloud Run metrics
gcloud monitoring metrics list --filter="metric.type:run.googleapis.com"
```

### Performance Monitoring

```sql
-- Query scan performance
SELECT 
  target,
  scan_type,
  AVG(EXTRACT(EPOCH FROM (completed_at - started_at))) as avg_duration_seconds,
  COUNT(*) as scan_count
FROM scan_queue 
WHERE status = 'completed'
GROUP BY target, scan_type
ORDER BY avg_duration_seconds DESC;

-- Find most vulnerable targets
SELECT 
  target,
  SUM(vulnerabilities_found) as total_vulns,
  COUNT(*) as scan_count
FROM scan_results
GROUP BY target
ORDER BY total_vulns DESC
LIMIT 10;
```

---

## 🔐 Security Best Practices

### IAM & Permissions

1. **Use least-privilege principle**
   ```powershell
   # Create service account for agents
   gcloud iam service-accounts create pentest-agent --display-name="Pentest Agent"
   
   # Grant minimal permissions
   gcloud projects add-iam-policy-binding PROJECT_ID \
     --member="serviceAccount:pentest-agent@PROJECT_ID.iam.gserviceaccount.com" \
     --role="roles/cloudsql.client"
   ```

2. **Secure secrets management**
   ```powershell
   # Store secrets in Secret Manager
   gcloud secrets create cloudsql-password --data-file=password.txt
   gcloud secrets create api-keys --data-file=api-keys.json
   ```

### Network Security

1. **VPC configuration**
   - Create dedicated VPC for pentest operations
   - Use private IPs for Cloud SQL
   - Configure firewall rules

2. **Cloud SQL security**
   - Enable SSL connections
   - Use private IP
   - Regular password rotation

### Data Protection

1. **Encryption at rest**
   - Cloud Storage: Customer-managed keys (CMEK)
   - Cloud SQL: Automatic encryption
   - Persistent disks: CMEK

2. **Data lifecycle**
   - Automatic deletion policies
   - Regular backups
   - Export sensitive data periodically

---

## 🚨 Troubleshooting

### Common Issues

**❌ "gcloud not found"**
```powershell
# Add to PATH
$env:Path += ";C:\Users\jamie\AppData\Local\Google\Cloud SDK\google-cloud-sdk\bin"
# Or reinstall SDK
winget install Google.CloudSDK
```

**❌ "Billing account not found"**
- Enable billing in Google Cloud Console
- Link billing account to project

**❌ "Authentication failed"**
```powershell
gcloud auth login
gcloud auth application-default login
```

**❌ "Cloud SQL connection failed"**
```powershell
# Check connection name format
gcloud sql instances describe INSTANCE_NAME --format="value(connectionName)"

# Test connection
gcloud sql connect INSTANCE_NAME --user=postgres
```

**❌ "Permission denied"**
```powershell
# Check IAM permissions
gcloud projects get-iam-policy PROJECT_ID

# Add missing roles
gcloud projects add-iam-policy-binding PROJECT_ID \
  --member="user:your-email@gmail.com" \
  --role="roles/storage.admin"
```

### Debug Mode

```powershell
# Enable verbose logging
export GOOGLE_CLOUD_PROJECT=your-project-id
export GOOGLE_APPLICATION_CREDENTIALS=path/to/service-account.json

# Run with debug
python cloud_pentest_agent.py --target example.com --debug
```

### Health Checks

```powershell
# Test all components
python test_gcp_integration.py

# Check Cloud Run service
curl -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  https://pentest-agent-HASH-ew.a.run.app/health

# Verify database schema
gcloud sql connect pentest-db --user=postgres --database=pentestkit
```

---

## 💰 Cost Optimization

### Estimated Costs (EUR/month)

| Service | Usage | Cost |
|---------|-------|------|
| **Cloud Run** | 100 hrs/month @ 2GB RAM | €10-15 |
| **Cloud SQL** | db-f1-micro (0.6GB) | €7-12 |  
| **Cloud Storage** | 50GB standard | €1-2 |
| **Cloud Logging** | 10GB logs | €1-3 |
| **Total** | Small to medium usage | **€19-32** |

### Cost Reduction Tips

1. **Use preemptible instances** (Compute Engine alternative)
2. **Set up automatic instance scaling** (scale to zero when idle)
3. **Implement storage lifecycle policies** (auto-delete old data)
4. **Monitor with budget alerts**

```powershell
# Set budget alert
gcloud billing budgets create \
  --billing-account=ACCOUNT_ID \
  --display-name="ProPentestKit Budget" \
  --budget-amount=50EUR
```

---

## 🤝 Contributing

### Development Setup

```powershell
# Clone and setup development environment
git clone https://github.com/your-repo/ProPentestKit.git
cd ProPentestKit

# Create development environment
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Set up development project
gcloud config configurations create dev
gcloud config set project propentestkit-dev
```

### Testing Changes

```powershell
# Run integration tests
python -m pytest tests/test_gcp_integration.py

# Test deployment
.\scripts\deploy_to_cloud.ps1 -ProjectId propentestkit-dev -Environment dev

# Run load tests
python tests/load_test_cloud_agents.py
```

---

## 📚 Additional Resources

### Documentation
- [Google Cloud SDK Documentation](https://cloud.google.com/sdk/docs)
- [Cloud Run Documentation](https://cloud.google.com/run/docs)
- [Cloud SQL for PostgreSQL](https://cloud.google.com/sql/docs/postgres)

### Tools & Utilities
- [Cloud Console](https://console.cloud.google.com)
- [Cloud Shell](https://shell.cloud.google.com)
- [gcloud CLI Reference](https://cloud.google.com/sdk/gcloud/reference)

### Support
- **Issues**: Create GitHub issue with `cloud-integration` label
- **Discussions**: Join our Discord community
- **Documentation**: Check `docs/` folder for detailed guides

---

## 🎉 Success! You're Cloud-Ready!

Your ProPentestKit is now equipped with enterprise-grade cloud capabilities:

✅ **Scalable** - Handle multiple targets simultaneously  
✅ **Persistent** - Never lose scan results  
✅ **Collaborative** - Share findings with your team  
✅ **Secure** - Isolated cloud execution  
✅ **Observable** - Full monitoring and logging  

**Happy Cloud Pentesting! 🚀☁️**