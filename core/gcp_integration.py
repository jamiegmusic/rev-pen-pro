"""
Google Cloud Platform Integration for ProPentestKit
Handles cloud storage, database connections, and scaling operations
"""
import os
import json
import yaml
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime
import asyncio
import aiofiles

try:
    from google.cloud import storage
    from google.cloud import logging as cloud_logging
    from google.cloud.sql.connector import Connector
    import sqlalchemy
    import psycopg2
    import pg8000
    from google.auth import default
    from google.auth.exceptions import DefaultCredentialsError
except ImportError as e:
    print(f"Google Cloud dependencies not installed: {e}")
    print("Run: pip install -r requirements.txt")

class GCPManager:
    """Manages all Google Cloud Platform integrations"""
    
    def __init__(self, config_path: str = None):
        self.config = self._load_config(config_path)
        self.project_id = self.config['google_cloud']['project_id']
        self.region = self.config['google_cloud']['region']
        
        # Initialize clients
        self.storage_client = None
        self.logging_client = None
        self.sql_connector = None
        self.db_engine = None
        
        # Authentication check
        self._check_authentication()
        
    def _load_config(self, config_path: str) -> Dict:
        """Load GCP configuration from YAML file"""
        if not config_path:
            config_path = os.path.join(os.path.dirname(__file__), '..', 'config', 'gcp_config.yaml')
        
        try:
            with open(config_path, 'r') as file:
                return yaml.safe_load(file)
        except FileNotFoundError:
            raise FileNotFoundError(f"GCP config file not found: {config_path}")
    
    def _check_authentication(self):
        """Check if Google Cloud authentication is properly configured"""
        try:
            credentials, project = default()
            logging.info(f"GCP Authentication successful. Project: {project}")
            return True
        except DefaultCredentialsError:
            logging.error("GCP Authentication failed. Run: gcloud auth application-default login")
            return False
    
    async def initialize_services(self):
        """Initialize all Google Cloud services"""
        try:
            # Initialize Storage
            self.storage_client = storage.Client(project=self.project_id)
            
            # Initialize Logging
            self.logging_client = cloud_logging.Client(project=self.project_id)
            self.logging_client.setup_logging()
            
            # Initialize SQL Connector
            self.sql_connector = Connector()
            
            logging.info("All GCP services initialized successfully")
            return True
        except Exception as e:
            logging.error(f"Failed to initialize GCP services: {e}")
            return False

class CloudStorageManager:
    """Manages Cloud Storage operations for artifacts and results"""
    
    def __init__(self, gcp_manager: GCPManager):
        self.gcp_manager = gcp_manager
        self.client = gcp_manager.storage_client
        self.bucket_name = gcp_manager.config['google_cloud']['storage']['bucket_name']
        self.locations = gcp_manager.config['google_cloud']['storage']['locations']
        
    async def create_bucket_if_not_exists(self):
        """Create storage bucket if it doesn't exist"""
        try:
            bucket = self.client.bucket(self.bucket_name)
            if not bucket.exists():
                bucket.location = self.gcp_manager.region
                bucket = self.client.create_bucket(bucket)
                logging.info(f"Created bucket: {self.bucket_name}")
            return True
        except Exception as e:
            logging.error(f"Failed to create bucket: {e}")
            return False
    
    async def upload_scan_results(self, local_path: str, target_name: str, scan_type: str = "general"):
        """Upload scan results to cloud storage"""
        try:
            bucket = self.client.bucket(self.bucket_name)
            remote_path = f"{self.locations['scan_results']}{scan_type}/{target_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            
            blob = bucket.blob(remote_path)
            blob.upload_from_filename(local_path)
            
            logging.info(f"Uploaded scan results: {remote_path}")
            return f"gs://{self.bucket_name}/{remote_path}"
        except Exception as e:
            logging.error(f"Failed to upload scan results: {e}")
            return None
    
    async def upload_cloned_app(self, local_path: str, app_name: str):
        """Upload cloned application artifacts"""
        try:
            bucket = self.client.bucket(self.bucket_name)
            remote_path = f"{self.locations['cloned_apps']}{app_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.tar.gz"
            
            blob = bucket.blob(remote_path)
            blob.upload_from_filename(local_path)
            
            logging.info(f"Uploaded cloned app: {remote_path}")
            return f"gs://{self.bucket_name}/{remote_path}"
        except Exception as e:
            logging.error(f"Failed to upload cloned app: {e}")
            return None
    
    async def upload_report(self, local_path: str, report_name: str, format_type: str = "html"):
        """Upload generated reports"""
        try:
            bucket = self.client.bucket(self.bucket_name)
            remote_path = f"{self.locations['reports']}{report_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{format_type}"
            
            blob = bucket.blob(remote_path)
            blob.upload_from_filename(local_path)
            
            logging.info(f"Uploaded report: {remote_path}")
            return f"gs://{self.bucket_name}/{remote_path}"
        except Exception as e:
            logging.error(f"Failed to upload report: {e}")
            return None
    
    async def download_artifact(self, remote_path: str, local_path: str):
        """Download artifact from cloud storage"""
        try:
            bucket = self.client.bucket(self.bucket_name)
            blob = bucket.blob(remote_path.replace(f"gs://{self.bucket_name}/", ""))
            blob.download_to_filename(local_path)
            
            logging.info(f"Downloaded artifact: {local_path}")
            return True
        except Exception as e:
            logging.error(f"Failed to download artifact: {e}")
            return False

class CloudSQLManager:
    """Manages Cloud SQL database connections and operations"""
    
    def __init__(self, gcp_manager: GCPManager):
        self.gcp_manager = gcp_manager
        self.connector = gcp_manager.sql_connector
        self.config = gcp_manager.config['google_cloud']['database']
        self.engine = None
        
    async def create_connection_pool(self):
        """Create SQLAlchemy engine with connection pooling"""
        try:
            def getconn():
                conn = self.connector.connect(
                    self.config['connection_name'],
                    "pg8000",
                    user=self.config['username'],
                    password=os.getenv('CLOUDSQL_PASSWORD'),
                    db=self.config['database_name']
                )
                return conn
            
            self.engine = sqlalchemy.create_engine(
                "postgresql+pg8000://",
                creator=getconn,
                pool_size=10,
                max_overflow=20,
                pool_timeout=30,
                pool_recycle=1800
            )
            
            logging.info("Cloud SQL connection pool created successfully")
            return True
        except Exception as e:
            logging.error(f"Failed to create Cloud SQL connection pool: {e}")
            return False
    
    async def execute_query(self, query: str, params: Dict = None):
        """Execute SQL query on Cloud SQL"""
        try:
            with self.engine.connect() as conn:
                result = conn.execute(sqlalchemy.text(query), params or {})
                return result.fetchall()
        except Exception as e:
            logging.error(f"Failed to execute query: {e}")
            return None
    
    async def insert_scan_result(self, scan_data: Dict):
        """Insert scan results into Cloud SQL"""
        try:
            query = """
                INSERT INTO scan_results (target, scan_type, timestamp, results, vulnerabilities_found)
                VALUES (:target, :scan_type, :timestamp, :results, :vuln_count)
            """
            params = {
                'target': scan_data.get('target'),
                'scan_type': scan_data.get('scan_type'),
                'timestamp': datetime.now(),
                'results': json.dumps(scan_data.get('results')),
                'vuln_count': len(scan_data.get('vulnerabilities', []))
            }
            
            with self.engine.connect() as conn:
                conn.execute(sqlalchemy.text(query), params)
                conn.commit()
            
            logging.info(f"Inserted scan results for {scan_data.get('target')}")
            return True
        except Exception as e:
            logging.error(f"Failed to insert scan results: {e}")
            return False

class CloudScalingManager:
    """Manages cloud-based scaling and deployment"""
    
    def __init__(self, gcp_manager: GCPManager):
        self.gcp_manager = gcp_manager
        self.config = gcp_manager.config['google_cloud']['cloud_run']
        
    async def deploy_agent_to_cloud_run(self, dockerfile_path: str):
        """Deploy pentest agent to Cloud Run for scaling"""
        commands = [
            f"gcloud builds submit --tag {self.config['image']} {os.path.dirname(dockerfile_path)}",
            f"""gcloud run deploy {self.config['service_name']} \\
                --image {self.config['image']} \\
                --platform managed \\
                --region {self.gcp_manager.region} \\
                --memory {self.config['memory']} \\
                --cpu {self.config['cpu']} \\
                --max-instances {self.config['max_instances']} \\
                --allow-unauthenticated"""
        ]
        
        try:
            for cmd in commands:
                process = await asyncio.create_subprocess_shell(
                    cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, stderr = await process.communicate()
                
                if process.returncode != 0:
                    logging.error(f"Command failed: {cmd}\nError: {stderr.decode()}")
                    return False
                    
            logging.info(f"Successfully deployed {self.config['service_name']} to Cloud Run")
            return True
        except Exception as e:
            logging.error(f"Failed to deploy to Cloud Run: {e}")
            return False
    
    async def scale_agents(self, instance_count: int):
        """Scale the number of running agent instances"""
        try:
            cmd = f"""gcloud run services update {self.config['service_name']} \\
                --region {self.gcp_manager.region} \\
                --min-instances 1 \\
                --max-instances {instance_count}"""
                
            process = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()
            
            if process.returncode == 0:
                logging.info(f"Scaled agents to {instance_count} instances")
                return True
            else:
                logging.error(f"Failed to scale: {stderr.decode()}")
                return False
        except Exception as e:
            logging.error(f"Failed to scale agents: {e}")
            return False

class CloudLoggingManager:
    """Manages centralized logging to Cloud Logging"""
    
    def __init__(self, gcp_manager: GCPManager):
        self.client = gcp_manager.logging_client
        self.config = gcp_manager.config['google_cloud']['logging']
        
    async def log_scan_event(self, event_data: Dict, severity: str = "INFO"):
        """Log scan events to Cloud Logging"""
        try:
            logger = self.client.logger(self.config['log_name'])
            
            entry_data = {
                'timestamp': datetime.now().isoformat(),
                'event_type': 'scan_event',
                'severity': severity,
                **event_data
            }
            
            logger.log_struct(entry_data, severity=severity)
            return True
        except Exception as e:
            logging.error(f"Failed to log to Cloud Logging: {e}")
            return False
    
    async def log_vulnerability_found(self, vuln_data: Dict):
        """Log vulnerability findings to Cloud Logging"""
        try:
            logger = self.client.logger(self.config['log_name'])
            
            entry_data = {
                'timestamp': datetime.now().isoformat(),
                'event_type': 'vulnerability_found',
                'severity': 'WARNING',
                **vuln_data
            }
            
            logger.log_struct(entry_data, severity='WARNING')
            return True
        except Exception as e:
            logging.error(f"Failed to log vulnerability: {e}")
            return False

# Main integration class that ties everything together
class ProPentestKitCloudIntegration:
    """Main cloud integration orchestrator"""
    
    def __init__(self, config_path: str = None):
        self.gcp_manager = GCPManager(config_path)
        self.storage_manager = None
        self.sql_manager = None
        self.scaling_manager = None
        self.logging_manager = None
        
    async def initialize(self):
        """Initialize all cloud services"""
        try:
            await self.gcp_manager.initialize_services()
            
            self.storage_manager = CloudStorageManager(self.gcp_manager)
            self.sql_manager = CloudSQLManager(self.gcp_manager)
            self.scaling_manager = CloudScalingManager(self.gcp_manager)
            self.logging_manager = CloudLoggingManager(self.gcp_manager)
            
            # Create bucket if needed
            await self.storage_manager.create_bucket_if_not_exists()
            
            # Create database connection pool
            await self.sql_manager.create_connection_pool()
            
            logging.info("ProPentestKit Cloud Integration initialized successfully")
            return True
        except Exception as e:
            logging.error(f"Failed to initialize cloud integration: {e}")
            return False
    
    async def process_scan_results(self, scan_data: Dict):
        """Process scan results - store in cloud and log"""
        try:
            # Store in Cloud SQL
            await self.sql_manager.insert_scan_result(scan_data)
            
            # Upload to Cloud Storage if local file exists
            if 'local_file_path' in scan_data:
                await self.storage_manager.upload_scan_results(
                    scan_data['local_file_path'],
                    scan_data['target'],
                    scan_data.get('scan_type', 'general')
                )
            
            # Log to Cloud Logging
            await self.logging_manager.log_scan_event(scan_data)
            
            # Log vulnerabilities found
            if scan_data.get('vulnerabilities'):
                for vuln in scan_data['vulnerabilities']:
                    await self.logging_manager.log_vulnerability_found(vuln)
            
            return True
        except Exception as e:
            logging.error(f"Failed to process scan results: {e}")
            return False

# Usage example and testing function
async def main():
    """Example usage of the cloud integration"""
    cloud_integration = ProPentestKitCloudIntegration()
    
    if await cloud_integration.initialize():
        print("✅ Cloud integration initialized successfully")
        
        # Example scan result processing
        sample_scan_data = {
            'target': 'example.com',
            'scan_type': 'nmap',
            'timestamp': datetime.now(),
            'results': {'ports': ['80', '443'], 'services': ['http', 'https']},
            'vulnerabilities': [
                {'type': 'SSL_WEAK_CIPHER', 'severity': 'medium', 'port': '443'}
            ]
        }
        
        await cloud_integration.process_scan_results(sample_scan_data)
        print("✅ Sample scan results processed")
    else:
        print("❌ Failed to initialize cloud integration")

if __name__ == "__main__":
    asyncio.run(main())