# STAF Installation and Deployment Guide

## Table of Contents
1. [Prerequisites](#prerequisites)
2. [System Requirements](#system-requirements)
3. [Installation Steps](#installation-steps)
4. [Configuration](#configuration)
5. [Testing and Validation](#testing-and-validation)
6. [ELK Stack Integration](#elk-stack-integration)
7. [Scheduling and Automation](#scheduling-and-automation)
8. [Troubleshooting](#troubleshooting)
9. [Security Best Practices](#security-best-practices)

---

## Prerequisites

### Knowledge Requirements
- Basic understanding of PowerShell and Python scripting
- Familiarity with OT/ICS security concepts
- Knowledge of network segmentation principles
- Understanding of NIST CSF, IEC 62443, and MITRE ATT&CK frameworks
- Experience with ELK stack (Elasticsearch, Logstash, Kibana) is helpful

### Access Requirements
- Administrator privileges on target Windows systems
- Root or sudo access on target Linux systems
- Network access to all OT zones requiring validation
- Access to security baseline documentation
- Access to ELK stack infrastructure (if using centralized logging)

### Security Clearances
- Approval from OT security team
- Change management approval
- Compliance with organizational security policies
- Coordination with SOC (Security Operations Center)

---

## System Requirements

### For PowerShell Scripts (Windows Environment)

**Minimum Requirements:**
- Windows Server 2016 or Windows 10 (Build 1809 or later)
- PowerShell 5.1 or higher
- .NET Framework 4.7.2 or higher
- 2 GB RAM (4 GB recommended)
- 500 MB free disk space for scripts and logs
- Network connectivity to target systems

**Recommended:**
- Windows Server 2019 or Windows 11
- PowerShell 7.x (PowerShell Core)
- 8 GB RAM
- SSD storage for faster execution

**Software Dependencies:**
```powershell
# Check PowerShell version
$PSVersionTable.PSVersion

# Check .NET Framework version
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP' -Recurse | 
  Get-ItemProperty -Name version -EA 0 | 
  Where { $_.PSChildName -match '^(?!S)\p{L}'} | 
  Select PSChildName, version
```

### For Python Scripts (Cross-Platform)

**Minimum Requirements:**
- Python 3.7 or higher
- pip package manager
- 2 GB RAM (4 GB recommended)
- 500 MB free disk space
- Network connectivity to target systems

**Recommended:**
- Python 3.10 or higher
- Virtual environment (venv or conda)
- 8 GB RAM

**Software Dependencies:**
```bash
# Check Python version
python3 --version

# Check pip version
pip3 --version
```

**Required Python Packages:**
```bash
# Install required packages
pip3 install -r requirements.txt
```

**requirements.txt:**
```
requests>=2.28.0
pyyaml>=6.0
python-dateutil>=2.8.2
elasticsearch>=8.0.0  # Optional, for direct ELK integration
logstash-formatter>=0.5.17  # Optional, for structured logging
```

### For ELK Stack (Central Monitoring)

**Minimum Requirements:**
- Elasticsearch 7.17 or higher (8.x recommended)
- Logstash 7.17 or higher
- Kibana 7.17 or higher
- 16 GB RAM for combined ELK stack
- 100 GB storage for 90-day retention

**Recommended:**
- Elasticsearch 8.11 or higher
- Dedicated servers for each component
- 32 GB RAM per Elasticsearch node
- SSD storage with RAID configuration
- Load balancer for high availability

---

## Installation Steps

### Step 1: Download Repository

```bash
# Clone the repository
git clone https://github.com/[organization]/STAF-artifacts.git
cd STAF-artifacts

# Verify download integrity
ls -la scripts/
ls -la templates/
ls -la docs/
```

### Step 2: Verify File Integrity

```powershell
# Windows - Check file hashes
Get-FileHash scripts\powershell\Validate-RDPHardening.ps1 -Algorithm SHA256
Get-FileHash scripts\python\validate_network_segmentation.py -Algorithm SHA256
```

```bash
# Linux - Check file hashes
sha256sum scripts/python/validate_network_segmentation.py
sha256sum templates/staf-config.yaml
```

### Step 3: Set Up PowerShell Environment (Windows)

```powershell
# 1. Set execution policy (if needed)
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

# 2. Navigate to scripts directory
cd scripts\powershell

# 3. Verify script signature (if using signed scripts)
Get-AuthenticodeSignature .\Validate-RDPHardening.ps1

# 4. Test basic execution
.\Validate-RDPHardening.ps1 -OutputFormat Console

# 5. Create logs directory
New-Item -Path "C:\STAF\logs" -ItemType Directory -Force
```

### Step 4: Set Up Python Environment (Linux/Windows)

```bash
# 1. Create virtual environment
python3 -m venv staf-env

# 2. Activate virtual environment
# Linux/macOS:
source staf-env/bin/activate
# Windows:
# staf-env\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Verify installation
python -c "import yaml; print('YAML module loaded successfully')"

# 5. Make scripts executable (Linux)
chmod +x scripts/python/*.py

# 6. Create logs directory
mkdir -p /var/log/staf
```

### Step 5: Configure Scripts for Your Environment

```bash
# 1. Copy configuration template
cp templates/staf-config.yaml config/production-config.yaml

# 2. Edit configuration
nano config/production-config.yaml
# OR
vim config/production-config.yaml

# 3. Validate configuration syntax
python -c "import yaml; yaml.safe_load(open('config/production-config.yaml'))"
```

---

## Configuration

### Basic Configuration

Edit `config/production-config.yaml`:

```yaml
general:
  organization_name: "Your Organization"
  environment_type: "Production"
  timezone: "Your/Timezone"

network_zones:
  level_0_process:
    ip_ranges:
      - "10.10.0.0/24"  # REPLACE with your actual ranges
    security_level: "SL-3"
```

### Security Baseline Configuration

Customize thresholds to match your security policies:

```yaml
security_baseline:
  authentication:
    password_max_age_days: 90        # Adjust per policy
    password_min_length: 14          # Adjust per policy
    account_lockout_threshold: 5     # Adjust per policy
    require_mfa: true
```

### Script-Specific Configuration

**PowerShell Scripts:**

Edit variables at the top of each script:

```powershell
# In Validate-RDPHardening.ps1
$Script:Config = @{
    MaxPasswordAge = 90          # Your policy
    MaxSessionIdleTime = 15      # Your policy (minutes)
    RequireNLA = $true
    RequireMFA = $true
}
```

**Python Scripts:**

Edit the `STAFConfig` class:

```python
# In validate_network_segmentation.py
class STAFConfig:
    NETWORK_ZONES = {
        "Level_0": {
            "ip_ranges": ["10.10.0.0/24"],  # Your ranges
            "security_level": "SL-3"
        }
    }
```

### Network Zone Mapping

Map your actual network to ISA-99/IEC 62443 zones:

```yaml
network_zones:
  # Level 0: Physical Process (replace with your subnets)
  level_0_process:
    description: "Field devices, PLCs, RTUs"
    ip_ranges:
      - "10.10.0.0/24"     # PLC Network
      - "10.10.1.0/24"     # RTU Network
    
  # Level 1: Basic Control
  level_1_control:
    description: "Local HMI, Controllers"
    ip_ranges:
      - "10.10.10.0/24"    # HMI Network
    
  # Level 2: Supervisory Control
  level_2_scada:
    description: "SCADA, Historians"
    ip_ranges:
      - "10.10.20.0/24"    # SCADA Network
```

---

## Testing and Validation

### Test in Lab Environment First

**CRITICAL**: Never test directly in production without lab validation!

```bash
# 1. Set up isolated test environment
# 2. Deploy one script at a time
# 3. Verify no operational impact
# 4. Review all output for accuracy
```

### Test PowerShell Scripts

```powershell
# Test 1: Syntax check
Get-Command .\Validate-RDPHardening.ps1 -Syntax

# Test 2: Dry run (if supported)
.\Validate-RDPHardening.ps1 -WhatIf

# Test 3: Test on single system
.\Validate-RDPHardening.ps1 -OutputFormat Console -Verbose

# Test 4: Verify JSON output
.\Validate-RDPHardening.ps1 -OutputFormat JSON
Get-Content .\STAF_RDP_Validation_*.json | ConvertFrom-Json

# Test 5: Check resource usage
Get-Process PowerShell | Select-Object CPU, WorkingSet
```

### Test Python Scripts

```bash
# Test 1: Syntax check
python -m py_compile scripts/python/validate_network_segmentation.py

# Test 2: Help text
python scripts/python/validate_network_segmentation.py --help

# Test 3: Test execution
python scripts/python/validate_network_segmentation.py -o test_output.json

# Test 4: Verify output
cat test_output.json | python -m json.tool

# Test 5: Check resource usage
top -p $(pgrep -f validate_network_segmentation)
```

### Validate Against Manual Audit

```bash
# 1. Run manual audit first
# 2. Document findings
# 3. Run STAF script
# 4. Compare results
# 5. Investigate discrepancies
# 6. Tune thresholds if needed
```

---

## ELK Stack Integration

### Logstash Configuration

Create `/etc/logstash/conf.d/staf-input.conf`:

```ruby
input {
  file {
    path => "/var/log/staf/*.json"
    start_position => "beginning"
    sincedb_path => "/var/lib/logstash/sincedb_staf"
    codec => json
    type => "staf_validation"
  }
}

filter {
  if [type] == "staf_validation" {
    # Add framework tags
    mutate {
      add_field => {
        "framework.nist_csf" => "%{[FrameworkMappings][NIST_CSF]}"
        "framework.iec_62443" => "%{[FrameworkMappings][IEC_62443]}"
        "framework.mitre_attack" => "%{[FrameworkMappings][MITRE_ATTACK]}"
      }
      add_tag => ["staf", "ot_security"]
    }
    
    # Extract risk level
    if [Summary][RiskDistribution][HIGH] > 0 {
      mutate { add_tag => ["high_risk"] }
    }
    
    # Parse timestamp
    date {
      match => ["ValidationTimestamp", "ISO8601"]
      target => "@timestamp"
    }
  }
}

output {
  if [type] == "staf_validation" {
    elasticsearch {
      hosts => ["localhost:9200"]
      index => "staf-%{+YYYY.MM.dd}"
      document_type => "_doc"
    }
  }
}
```

### Elasticsearch Index Template

Create index template for optimized storage:

```bash
curl -X PUT "localhost:9200/_template/staf_template" -H 'Content-Type: application/json' -d'
{
  "index_patterns": ["staf-*"],
  "settings": {
    "number_of_shards": 2,
    "number_of_replicas": 1,
    "index.lifecycle.name": "staf-policy",
    "index.lifecycle.rollover_alias": "staf"
  },
  "mappings": {
    "properties": {
      "SystemInfo": { "type": "object" },
      "ValidationResults": { "type": "nested" },
      "Summary.ComplianceScore": { "type": "float" },
      "CriticalityLevel": { "type": "keyword" },
      "@timestamp": { "type": "date" }
    }
  }
}
'
```

### Kibana Dashboard Import

```bash
# Import pre-built dashboard
curl -X POST "localhost:5601/api/saved_objects/_import" \
  -H "kbn-xsrf: true" \
  --form file=@templates/kibana-dashboard.ndjson
```

---

## Scheduling and Automation

### Windows Task Scheduler

```powershell
# Create scheduled task for RDP validation
$action = New-ScheduledTaskAction `
  -Execute "PowerShell.exe" `
  -Argument "-File C:\STAF\scripts\powershell\Validate-RDPHardening.ps1 -OutputFormat JSON" `
  -WorkingDirectory "C:\STAF\logs"

$trigger = New-ScheduledTaskTrigger -Daily -At 2AM

$principal = New-ScheduledTaskPrincipal `
  -UserId "SYSTEM" `
  -LogonType ServiceAccount `
  -RunLevel Highest

$settings = New-ScheduledTaskSettingsSet `
  -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries `
  -StartWhenAvailable

Register-ScheduledTask `
  -TaskName "STAF-RDP-Validation" `
  -Action $action `
  -Trigger $trigger `
  -Principal $principal `
  -Settings $settings `
  -Description "Daily RDP security validation"
```

### Linux Cron

```bash
# Edit crontab
crontab -e

# Add entries (run at 2 AM daily)
0 2 * * * /usr/bin/python3 /opt/staf/scripts/python/validate_network_segmentation.py -o /var/log/staf/network_$(date +\%Y\%m\%d).json >> /var/log/staf/execution.log 2>&1

# Weekly log integrity check (Sunday at 3 AM)
0 3 * * 0 /usr/bin/python3 /opt/staf/scripts/python/validate_log_integrity.py -o /var/log/staf/logs_$(date +\%Y\%m\%d).json >> /var/log/staf/execution.log 2>&1
```

### Monitoring Script Execution

```bash
# Create monitoring script
cat > /opt/staf/monitor.sh << 'EOF'
#!/bin/bash
LOGFILE="/var/log/staf/execution.log"
LASTLINE=$(tail -1 $LOGFILE)

if echo "$LASTLINE" | grep -q "ERROR"; then
    echo "STAF execution error detected" | \
    mail -s "STAF Alert" security-team@example.com
fi
EOF

chmod +x /opt/staf/monitor.sh

# Add to cron (check every hour)
0 * * * * /opt/staf/monitor.sh
```

---

## Troubleshooting

### Common Issues

#### Issue 1: PowerShell Execution Policy

**Symptom**: Scripts won't run, error about execution policy

**Solution**:
```powershell
# Check current policy
Get-ExecutionPolicy

# Set policy for current user
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

# OR bypass for single script
PowerShell.exe -ExecutionPolicy Bypass -File .\Validate-RDPHardening.ps1
```

#### Issue 2: Permission Denied

**Symptom**: Scripts fail with access denied errors

**Solution**:
```powershell
# Windows: Run as Administrator
Right-click PowerShell → "Run as Administrator"

# Linux: Use sudo or configure proper permissions
sudo python3 validate_network_segmentation.py
```

#### Issue 3: Module Not Found

**Symptom**: Python import errors

**Solution**:
```bash
# Ensure virtual environment is activated
source staf-env/bin/activate

# Reinstall requirements
pip install -r requirements.txt --force-reinstall

# Verify installation
pip list | grep requests
```

#### Issue 4: Network Timeout

**Symptom**: Scripts timeout when checking remote systems

**Solution**:
```yaml
# Increase timeout in config
script_execution:
  script_timeout_minutes: 20  # Increase from default
  retry_on_failure: true
  max_retries: 3
```

#### Issue 5: ELK Connection Failed

**Symptom**: Cannot connect to Elasticsearch

**Solution**:
```bash
# Test connectivity
curl -X GET "localhost:9200"

# Check Logstash is running
systemctl status logstash

# Verify firewall rules
sudo firewall-cmd --list-all
```

### Debugging Tips

```powershell
# Enable verbose output in PowerShell
.\Validate-RDPHardening.ps1 -Verbose

# Check Windows Event Log
Get-EventLog -LogName Application -Source "PowerShell" -Newest 10

# Review script output
Get-Content .\STAF_RDP_Validation_*.json | ConvertFrom-Json | Format-List
```

```bash
# Enable Python debugging
python -m pdb validate_network_segmentation.py

# Check system logs
journalctl -u cron -f

# Monitor in real-time
tail -f /var/log/staf/execution.log
```

---

## Security Best Practices

### 1. Access Control

```bash
# Set proper file permissions (Linux)
chmod 750 /opt/staf/scripts/python/*.py
chown root:security-team /opt/staf/scripts/python/*.py

# Restrict config file access
chmod 640 /opt/staf/config/production-config.yaml
chown root:security-team /opt/staf/config/production-config.yaml
```

### 2. Credential Management

**Never hardcode credentials!**

```powershell
# Use Windows Credential Manager
$cred = Get-Credential
# Store: cmdkey /add:server /user:username /pass:password

# Use encrypted strings
$secureString = ConvertTo-SecureString "password" -AsPlainText -Force
$encryptedString = ConvertFrom-SecureString $secureString
```

```bash
# Use environment variables
export ELK_PASSWORD=$(cat /secure/path/password.txt)

# Use secrets management
# - HashiCorp Vault
# - AWS Secrets Manager
# - Azure Key Vault
```

### 3. Logging and Auditing

```yaml
# Enable comprehensive logging
logging:
  log_script_execution: true
  log_all_checks: true
  log_configuration_access: true
  centralized_logging: true
  syslog_server: "syslog.example.com"
```

### 4. Change Management

Before deploying to production:
1. ✅ Test in lab environment
2. ✅ Document all changes
3. ✅ Obtain change approval
4. ✅ Schedule deployment during maintenance window
5. ✅ Have rollback plan ready
6. ✅ Monitor for 24 hours post-deployment

### 5. Regular Updates

```bash
# Check for repository updates monthly
cd /opt/staf
git fetch
git log HEAD..origin/main

# Review and apply updates
git pull origin main

# Re-run tests after updates
python -m pytest tests/
```

---

## Next Steps

After successful installation:

1. **Review Configuration**: Verify all settings match your environment
2. **Test Thoroughly**: Run complete test suite in lab
3. **Gradual Rollout**: Deploy to pilot systems first
4. **Monitor Closely**: Watch for false positives and performance issues
5. **Tune Thresholds**: Adjust baselines based on initial results
6. **Train Team**: Ensure SOC staff understand alerts and response procedures
7. **Document Customizations**: Keep record of all modifications

## Support

For questions or issues:
- GitHub Issues: https://github.com/[organization]/STAF-artifacts/issues
- Email: ot-security-research@example.com
- Documentation: See `/docs` directory for additional guides

---

**Last Updated**: November 2024
**Guide Version**: 1.0
**Tested On**: Windows Server 2019, Ubuntu 22.04, Python 3.10, PowerShell 7.3
