#!/usr/bin/env python3
"""
Cloud Dashboard for ProPentestKit
Web interface for monitoring and managing cloud-based penetration testing
"""

import os
import asyncio
from flask import Flask, render_template, request, jsonify, redirect, url_for
from datetime import datetime, timedelta
import json
from typing import Dict, List

from core.gcp_integration import ProPentestKitCloudIntegration
from cloud_pentest_agent import CloudPentestAgent

app = Flask(__name__)
cloud_integration = None
cloud_agent = None

@app.before_first_request
async def initialize_services():
    """Initialize cloud services on first request"""
    global cloud_integration, cloud_agent
    
    try:
        cloud_integration = ProPentestKitCloudIntegration()
        await cloud_integration.initialize()
        
        cloud_agent = CloudPentestAgent()
        await cloud_agent.initialize()
        
        print("✅ Cloud dashboard services initialized")
    except Exception as e:
        print(f"❌ Failed to initialize cloud services: {e}")

@app.route('/')
def dashboard():
    """Main dashboard view"""
    return render_template('cloud_dashboard.html')

@app.route('/api/scans/status')
async def get_scan_status():
    """Get current scan status"""
    try:
        if not cloud_integration or not cloud_integration.sql_manager:
            return jsonify({'error': 'Cloud services not initialized'}), 500
        
        # Get recent scans
        query = """
            SELECT target, scan_type, status, created_at, completed_at
            FROM scan_results 
            ORDER BY created_at DESC 
            LIMIT 50
        """
        
        recent_scans = await cloud_integration.sql_manager.execute_query(query)
        
        # Get queue status
        queue_query = """
            SELECT COUNT(*) as pending_count
            FROM scan_queue 
            WHERE status = 'pending'
        """
        queue_result = await cloud_integration.sql_manager.execute_query(queue_query)
        pending_count = queue_result[0][0] if queue_result else 0
        
        # Get active scans
        active_query = """
            SELECT COUNT(*) as active_count
            FROM scan_queue 
            WHERE status = 'running'
        """
        active_result = await cloud_integration.sql_manager.execute_query(active_query)
        active_count = active_result[0][0] if active_result else 0
        
        return jsonify({
            'recent_scans': [
                {
                    'target': scan[0],
                    'scan_type': scan[1],
                    'status': scan[2],
                    'created_at': scan[3].isoformat() if scan[3] else None,
                    'completed_at': scan[4].isoformat() if scan[4] else None
                }
                for scan in recent_scans
            ],
            'queue_status': {
                'pending': pending_count,
                'active': active_count
            }
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/scans/queue', methods=['POST'])
async def queue_scan():
    """Queue a new scan"""
    try:
        data = request.get_json()
        target = data.get('target')
        scan_types = data.get('scan_types', ['nmap', 'nuclei'])
        priority = data.get('priority', 5)
        
        if not target:
            return jsonify({'error': 'Target is required'}), 400
        
        if not cloud_agent:
            return jsonify({'error': 'Cloud agent not initialized'}), 500
        
        scan_id = await cloud_agent.queue_scan(target, scan_types, priority)
        
        return jsonify({
            'success': True,
            'scan_id': scan_id,
            'message': f'Scan queued for {target}'
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/scans/<scan_id>/results')
async def get_scan_results(scan_id):
    """Get results for a specific scan"""
    try:
        if not cloud_integration or not cloud_integration.sql_manager:
            return jsonify({'error': 'Cloud services not initialized'}), 500
        
        query = """
            SELECT target, scan_type, timestamp, results, vulnerabilities_found, status
            FROM scan_results 
            WHERE id = :scan_id OR target LIKE :target_pattern
        """
        
        # Extract target from scan_id for pattern matching
        target_pattern = f"%{scan_id.split('_')[-1].replace('_', '.')}%"
        
        results = await cloud_integration.sql_manager.execute_query(
            query, 
            {'scan_id': scan_id, 'target_pattern': target_pattern}
        )
        
        if not results:
            return jsonify({'error': 'Scan results not found'}), 404
        
        scan_data = results[0]
        return jsonify({
            'target': scan_data[0],
            'scan_type': scan_data[1],
            'timestamp': scan_data[2].isoformat() if scan_data[2] else None,
            'results': json.loads(scan_data[3]) if scan_data[3] else {},
            'vulnerabilities_found': scan_data[4],
            'status': scan_data[5]
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/stats/overview')
async def get_overview_stats():
    """Get overview statistics"""
    try:
        if not cloud_integration or not cloud_integration.sql_manager:
            return jsonify({'error': 'Cloud services not initialized'}), 500
        
        # Get stats for last 30 days
        thirty_days_ago = datetime.now() - timedelta(days=30)
        
        queries = {
            'total_scans': """
                SELECT COUNT(*) FROM scan_results 
                WHERE timestamp >= :thirty_days_ago
            """,
            'total_vulnerabilities': """
                SELECT SUM(vulnerabilities_found) FROM scan_results 
                WHERE timestamp >= :thirty_days_ago
            """,
            'scans_by_day': """
                SELECT DATE(timestamp) as scan_date, COUNT(*) as count
                FROM scan_results 
                WHERE timestamp >= :thirty_days_ago
                GROUP BY DATE(timestamp)
                ORDER BY scan_date
            """,
            'vulnerabilities_by_severity': """
                SELECT severity, COUNT(*) as count
                FROM vulnerability_findings vf
                JOIN scan_results sr ON vf.scan_id = sr.id
                WHERE sr.timestamp >= :thirty_days_ago
                GROUP BY severity
            """
        }
        
        stats = {}
        params = {'thirty_days_ago': thirty_days_ago}
        
        for stat_name, query in queries.items():
            result = await cloud_integration.sql_manager.execute_query(query, params)
            
            if stat_name in ['total_scans', 'total_vulnerabilities']:
                stats[stat_name] = result[0][0] if result and result[0][0] else 0
            else:
                stats[stat_name] = [
                    {'date' if 'date' in stat_name else 'severity': row[0], 'count': row[1]}
                    for row in result
                ] if result else []
        
        return jsonify(stats)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/cloud/status')
async def get_cloud_status():
    """Get cloud infrastructure status"""
    try:
        # Check Cloud Storage
        storage_status = "healthy"
        try:
            if cloud_integration and cloud_integration.storage_manager:
                await cloud_integration.storage_manager.create_bucket_if_not_exists()
        except Exception:
            storage_status = "error"
        
        # Check Cloud SQL
        sql_status = "healthy"
        try:
            if cloud_integration and cloud_integration.sql_manager:
                await cloud_integration.sql_manager.execute_query("SELECT 1")
        except Exception:
            sql_status = "error"
        
        # Check agent instances (placeholder - would integrate with Cloud Run API)
        agent_status = {
            'active_instances': 1,
            'max_instances': 10,
            'status': 'healthy'
        }
        
        return jsonify({
            'storage': {'status': storage_status},
            'database': {'status': sql_status},
            'agents': agent_status,
            'timestamp': datetime.now().isoformat()
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Create cloud dashboard template
@app.route('/templates/cloud_dashboard.html')
def serve_dashboard_template():
    """Serve the dashboard template (for development)"""
    template_content = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ProPentestKit Cloud Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            min-height: 100vh;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        .header {
            text-align: center;
            margin-bottom: 40px;
        }
        .header h1 {
            font-size: 2.5rem;
            margin-bottom: 10px;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 40px;
        }
        .stat-card {
            background: rgba(255, 255, 255, 0.1);
            padding: 20px;
            border-radius: 10px;
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255, 255, 255, 0.2);
        }
        .stat-card h3 {
            font-size: 1.2rem;
            margin-bottom: 10px;
            opacity: 0.8;
        }
        .stat-card .value {
            font-size: 2rem;
            font-weight: bold;
            color: #4fd1c7;
        }
        .scan-form {
            background: rgba(255, 255, 255, 0.1);
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 40px;
            backdrop-filter: blur(10px);
        }
        .form-group {
            margin-bottom: 20px;
        }
        .form-group label {
            display: block;
            margin-bottom: 5px;
            font-weight: 600;
        }
        .form-group input, .form-group select {
            width: 100%;
            padding: 10px;
            border: 1px solid rgba(255, 255, 255, 0.3);
            border-radius: 5px;
            background: rgba(255, 255, 255, 0.1);
            color: white;
        }
        .form-group input::placeholder {
            color: rgba(255, 255, 255, 0.7);
        }
        .btn {
            background: #4fd1c7;
            color: white;
            border: none;
            padding: 12px 30px;
            border-radius: 5px;
            cursor: pointer;
            font-size: 1rem;
            font-weight: 600;
            transition: background 0.3s;
        }
        .btn:hover {
            background: #45b7aa;
        }
        .recent-scans {
            background: rgba(255, 255, 255, 0.1);
            padding: 20px;
            border-radius: 10px;
            backdrop-filter: blur(10px);
        }
        .scan-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 10px 0;
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
        }
        .scan-item:last-child {
            border-bottom: none;
        }
        .status {
            padding: 5px 10px;
            border-radius: 15px;
            font-size: 0.8rem;
            font-weight: bold;
        }
        .status.completed { background: #4caf50; }
        .status.running { background: #ff9800; }
        .status.pending { background: #2196f3; }
        .status.failed { background: #f44336; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>☁️ ProPentestKit Cloud Dashboard</h1>
            <p>Scalable penetration testing in the cloud</p>
        </div>
        
        <div class="stats-grid" id="stats-grid">
            <div class="stat-card">
                <h3>Total Scans (30d)</h3>
                <div class="value" id="total-scans">-</div>
            </div>
            <div class="stat-card">
                <h3>Vulnerabilities Found</h3>
                <div class="value" id="total-vulns">-</div>
            </div>
            <div class="stat-card">
                <h3>Pending Scans</h3>
                <div class="value" id="pending-scans">-</div>
            </div>
            <div class="stat-card">
                <h3>Active Agents</h3>
                <div class="value" id="active-agents">-</div>
            </div>
        </div>
        
        <div class="scan-form">
            <h2>🚀 Queue New Scan</h2>
            <form id="scan-form">
                <div class="form-group">
                    <label for="target">Target</label>
                    <input type="text" id="target" name="target" placeholder="example.com" required>
                </div>
                <div class="form-group">
                    <label for="scan-types">Scan Types</label>
                    <select id="scan-types" name="scan_types" multiple>
                        <option value="nmap" selected>Nmap Port Scan</option>
                        <option value="nuclei" selected>Nuclei Vulnerability Scan</option>
                        <option value="gobuster">Gobuster Directory Scan</option>
                        <option value="deep_analysis">Deep Security Analysis</option>
                        <option value="ai_analysis">AI-Powered Analysis</option>
                    </select>
                </div>
                <div class="form-group">
                    <label for="priority">Priority (1-10)</label>
                    <input type="number" id="priority" name="priority" min="1" max="10" value="5">
                </div>
                <button type="submit" class="btn">Queue Scan</button>
            </form>
        </div>
        
        <div class="recent-scans">
            <h2>📋 Recent Scans</h2>
            <div id="recent-scans-list">
                <div class="scan-item">
                    <div>Loading...</div>
                </div>
            </div>
        </div>
    </div>
    
    <script>
        // Update stats
        async function updateStats() {
            try {
                const response = await fetch('/api/stats/overview');
                const stats = await response.json();
                
                document.getElementById('total-scans').textContent = stats.total_scans || 0;
                document.getElementById('total-vulns').textContent = stats.total_vulnerabilities || 0;
                
                const statusResponse = await fetch('/api/scans/status');
                const status = await statusResponse.json();
                
                document.getElementById('pending-scans').textContent = status.queue_status?.pending || 0;
                document.getElementById('active-agents').textContent = status.queue_status?.active || 0;
                
                updateRecentScans(status.recent_scans);
                
            } catch (error) {
                console.error('Error updating stats:', error);
            }
        }
        
        // Update recent scans list
        function updateRecentScans(scans) {
            const container = document.getElementById('recent-scans-list');
            if (!scans || scans.length === 0) {
                container.innerHTML = '<div class="scan-item"><div>No recent scans</div></div>';
                return;
            }
            
            container.innerHTML = scans.slice(0, 10).map(scan => `
                <div class="scan-item">
                    <div>
                        <strong>${scan.target}</strong><br>
                        <small>${scan.scan_type} - ${new Date(scan.created_at).toLocaleString()}</small>
                    </div>
                    <span class="status ${scan.status}">${scan.status}</span>
                </div>
            `).join('');
        }
        
        // Handle scan form submission
        document.getElementById('scan-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            
            const formData = new FormData(e.target);
            const scanTypes = Array.from(document.getElementById('scan-types').selectedOptions).map(opt => opt.value);
            
            const data = {
                target: formData.get('target'),
                scan_types: scanTypes,
                priority: parseInt(formData.get('priority'))
            };
            
            try {
                const response = await fetch('/api/scans/queue', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(data)
                });
                
                const result = await response.json();
                
                if (result.success) {
                    alert(`Scan queued successfully! ID: ${result.scan_id}`);
                    e.target.reset();
                    setTimeout(updateStats, 1000); // Refresh stats
                } else {
                    alert(`Error: ${result.error}`);
                }
                
            } catch (error) {
                alert(`Error queuing scan: ${error.message}`);
            }
        });
        
        // Initial load and periodic updates
        updateStats();
        setInterval(updateStats, 30000); // Update every 30 seconds
    </script>
</body>
</html>
    """
    
    from flask import Response
    return Response(template_content, mimetype='text/html')

if __name__ == '__main__':
    # Set up for Cloud Run deployment
    port = int(os.environ.get('PORT', 8080))
    
    app.run(
        host='0.0.0.0',
        port=port,
        debug=os.environ.get('ENVIRONMENT') != 'production'
    )