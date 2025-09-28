#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Deploy ProPentestKit to Google Cloud Platform
.DESCRIPTION
    This script automates the deployment of ProPentestKit to GCP including:
    - Creating Cloud Storage buckets
    - Setting up Cloud SQL database
    - Building and deploying to Cloud Run
    - Configuring IAM and permissions
.PARAMETER ProjectId
    Google Cloud Project ID
.PARAMETER Region
    GCP Region for deployments (default: europe-west2)
.PARAMETER Environment
    Deployment environment: dev, staging, prod (default: dev)
.EXAMPLE
    .\deploy_to_cloud.ps1 -ProjectId "sturdy-conduit-464122-g7" -Environment "prod"
#>

param(
    [Parameter(Mandatory=$true)]
    [string]$ProjectId,
    
    [Parameter(Mandatory=$false)]
    [string]$Region = "europe-west2",
    
    [Parameter(Mandatory=$false)]
    [ValidateSet("dev", "staging", "prod")]
    [string]$Environment = "dev"
)

# Configuration
$BucketName = "propentestkit-artifacts-$Environment"
$CloudSQLInstance = "pentest-db-$Environment"
$CloudRunService = "pentest-agent-$Environment"
$ImageName = "gcr.io/$ProjectId/pentest-agent:$Environment"

Write-Host "🚀 Starting ProPentestKit Cloud Deployment" -ForegroundColor Green
Write-Host "Project: $ProjectId" -ForegroundColor Cyan
Write-Host "Region: $Region" -ForegroundColor Cyan
Write-Host "Environment: $Environment" -ForegroundColor Cyan

# Step 1: Set project and authenticate
Write-Host "`n📋 Step 1: Setting up project and authentication..." -ForegroundColor Yellow
gcloud config set project $ProjectId
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to set project. Please ensure you're authenticated: gcloud auth login"
    exit 1
}

# Step 2: Enable required APIs
Write-Host "`n🔧 Step 2: Enabling required APIs..." -ForegroundColor Yellow
$apis = @(
    "cloudbuild.googleapis.com",
    "run.googleapis.com", 
    "sqladmin.googleapis.com",
    "storage.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com"
)

foreach ($api in $apis) {
    Write-Host "Enabling $api..." -ForegroundColor White
    gcloud services enable $api
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Failed to enable $api - may need billing account setup"
    }
}

# Step 3: Create Cloud Storage bucket
Write-Host "`n🪣 Step 3: Creating Cloud Storage bucket..." -ForegroundColor Yellow
gsutil mb -l $Region gs://$BucketName 2>$null
if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ Created bucket: gs://$BucketName" -ForegroundColor Green
} else {
    Write-Host "ℹ️ Bucket gs://$BucketName already exists or creation failed" -ForegroundColor Yellow
}

# Set bucket lifecycle policy
$lifecyclePolicy = @"
{
  "lifecycle": {
    "rule": [
      {
        "action": {"type": "Delete"},
        "condition": {"age": 90}
      }
    ]
  }
}
"@

$lifecyclePolicy | Out-File -FilePath "lifecycle.json" -Encoding utf8
gsutil lifecycle set lifecycle.json gs://$BucketName
Remove-Item "lifecycle.json" -ErrorAction SilentlyContinue

# Step 4: Create Cloud SQL instance
Write-Host "`n🗄️ Step 4: Creating Cloud SQL instance..." -ForegroundColor Yellow
$sqlExists = gcloud sql instances describe $CloudSQLInstance --format="value(name)" 2>$null
if (-not $sqlExists) {
    Write-Host "Creating Cloud SQL instance (this may take several minutes)..." -ForegroundColor White
    gcloud sql instances create $CloudSQLInstance `
        --database-version=POSTGRES_15 `
        --tier=db-f1-micro `
        --region=$Region `
        --storage-type=SSD `
        --storage-size=10GB `
        --backup `
        --backup-start-time=03:00
    
    if ($LASTEXITCODE -eq 0) {
        Write-Host "✅ Created Cloud SQL instance: $CloudSQLInstance" -ForegroundColor Green
        
        # Create database
        gcloud sql databases create pentestkit --instance=$CloudSQLInstance
        
        # Set random password
        $password = -join ((1..16) | ForEach {[char]((65..90) + (97..122) + (48..57) | Get-Random)})
        gcloud sql users set-password postgres --instance=$CloudSQLInstance --password=$password
        
        Write-Host "📝 Database password set. Store this securely: $password" -ForegroundColor Magenta
        Write-Host "💡 Set environment variable: `$env:CLOUDSQL_PASSWORD='$password'" -ForegroundColor Cyan
    } else {
        Write-Error "Failed to create Cloud SQL instance"
        exit 1
    }
} else {
    Write-Host "✅ Cloud SQL instance $CloudSQLInstance already exists" -ForegroundColor Green
}

# Step 5: Build and push Docker image
Write-Host "`n🐳 Step 5: Building and pushing Docker image..." -ForegroundColor Yellow
$buildContext = Split-Path -Parent $PSScriptRoot

gcloud builds submit --tag $ImageName $buildContext
if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ Built and pushed image: $ImageName" -ForegroundColor Green
} else {
    Write-Error "Failed to build Docker image"
    exit 1
}

# Step 6: Deploy to Cloud Run
Write-Host "`n🏃 Step 6: Deploying to Cloud Run..." -ForegroundColor Yellow

# Get Cloud SQL connection name
$connectionName = gcloud sql instances describe $CloudSQLInstance --format="value(connectionName)"

gcloud run deploy $CloudRunService `
    --image $ImageName `
    --platform managed `
    --region $Region `
    --memory 2Gi `
    --cpu 1 `
    --min-instances 0 `
    --max-instances 10 `
    --port 8080 `
    --set-env-vars "ENVIRONMENT=$Environment,GCP_PROJECT_ID=$ProjectId,CLOUDSQL_CONNECTION_NAME=$connectionName" `
    --set-cloudsql-instances $connectionName `
    --allow-unauthenticated

if ($LASTEXITCODE -eq 0) {
    $serviceUrl = gcloud run services describe $CloudRunService --region=$Region --format="value(status.url)"
    Write-Host "✅ Deployed to Cloud Run: $serviceUrl" -ForegroundColor Green
} else {
    Write-Error "Failed to deploy to Cloud Run"
    exit 1
}

# Step 7: Set up IAM permissions
Write-Host "`n🔐 Step 7: Setting up IAM permissions..." -ForegroundColor Yellow

# Get Cloud Run service account
$serviceAccount = gcloud run services describe $CloudRunService --region=$Region --format="value(spec.template.spec.serviceAccountName)"

# Grant necessary permissions
$roles = @(
    "roles/cloudsql.client",
    "roles/storage.objectAdmin", 
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter"
)

foreach ($role in $roles) {
    gcloud projects add-iam-policy-binding $ProjectId `
        --member="serviceAccount:$serviceAccount" `
        --role=$role
}

# Step 8: Create database schema (if needed)
Write-Host "`n📊 Step 8: Setting up database schema..." -ForegroundColor Yellow
# This would typically involve running migration scripts
# For now, we'll create a basic schema

$schemaSQL = @"
-- Create scan_results table
CREATE TABLE IF NOT EXISTS scan_results (
    id SERIAL PRIMARY KEY,
    target VARCHAR(255) NOT NULL,
    scan_type VARCHAR(50) NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    results JSONB,
    vulnerabilities_found INTEGER DEFAULT 0,
    status VARCHAR(20) DEFAULT 'completed'
);

-- Create vulnerability_findings table  
CREATE TABLE IF NOT EXISTS vulnerability_findings (
    id SERIAL PRIMARY KEY,
    scan_id INTEGER REFERENCES scan_results(id),
    vulnerability_type VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    description TEXT,
    port INTEGER,
    service VARCHAR(50),
    remediation TEXT,
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create scan_queue table for scaling
CREATE TABLE IF NOT EXISTS scan_queue (
    id SERIAL PRIMARY KEY,
    target VARCHAR(255) NOT NULL,
    scan_types TEXT[] NOT NULL,
    priority INTEGER DEFAULT 5,
    status VARCHAR(20) DEFAULT 'pending',
    assigned_agent VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP,
    completed_at TIMESTAMP
);

-- Create indexes for performance
CREATE INDEX IF NOT EXISTS idx_scan_results_target ON scan_results(target);
CREATE INDEX IF NOT EXISTS idx_scan_results_timestamp ON scan_results(timestamp);
CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_severity ON vulnerability_findings(severity);
CREATE INDEX IF NOT EXISTS idx_scan_queue_status ON scan_queue(status);
"@

$schemaSQL | Out-File -FilePath "schema.sql" -Encoding utf8

# Connect to Cloud SQL and run schema
Write-Host "Applying database schema..." -ForegroundColor White
gcloud sql connect $CloudSQLInstance --user=postgres --database=pentestkit < schema.sql
Remove-Item "schema.sql" -ErrorAction SilentlyContinue

# Step 9: Final verification
Write-Host "`n✅ Deployment completed successfully!" -ForegroundColor Green
Write-Host "`n📋 Deployment Summary:" -ForegroundColor Yellow
Write-Host "  🌐 Cloud Run Service: $serviceUrl" -ForegroundColor White  
Write-Host "  🗄️ Cloud SQL Instance: $CloudSQLInstance" -ForegroundColor White
Write-Host "  🪣 Storage Bucket: gs://$BucketName" -ForegroundColor White
Write-Host "  🐳 Docker Image: $ImageName" -ForegroundColor White

Write-Host "`n🔧 Next Steps:" -ForegroundColor Yellow
Write-Host "  1. Set CLOUDSQL_PASSWORD environment variable in Cloud Run" -ForegroundColor White
Write-Host "  2. Configure API keys in environment variables" -ForegroundColor White
Write-Host "  3. Test the deployment by accessing: $serviceUrl" -ForegroundColor White
Write-Host "  4. Monitor logs: gcloud run logs tail $CloudRunService --region=$Region" -ForegroundColor White

Write-Host "`n🎉 ProPentestKit is now running in the cloud!" -ForegroundColor Green