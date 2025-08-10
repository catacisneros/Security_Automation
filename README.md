# Security Automation Scripts

A comprehensive collection of security automation tools designed to save time for security analysts by automating IOC checking, log analysis, and security assessments across multiple platforms.

## 🎯 Features

- **IOC Checker**: Automatically checks IOCs against VirusTotal and Shodan APIs
- **Log Analyzer**: Parses and analyzes security logs for anomalies and threats
- **Cross-Platform Support**: Python, PowerShell (Windows), and Bash (Linux/Unix) versions
- **Rich Visualizations**: Generates charts and reports for easy analysis
- **Automated Anomaly Detection**: Identifies suspicious patterns and behaviors
- **Comprehensive Reporting**: HTML, JSON, and CSV output formats

## 🚀 Quick Start

### Prerequisites

- Python 3.8+ (for Python scripts)
- PowerShell 5.0+ (for Windows scripts)
- Bash 4.0+ (for Linux/Unix scripts)
- API keys for VirusTotal and Shodan (optional)

### Installation

1. **Clone or download the repository**
2. **Install Python dependencies** (for Python scripts):
   ```bash
   pip install -r requirements.txt
   ```

3. **Set up API keys** (optional):
   - Copy `env_example.txt` to `.env`
   - Add your VirusTotal and Shodan API keys

4. **Make scripts executable** (Linux/Unix):
   ```bash
   chmod +x security_automation.sh
   chmod +x ioc_checker.py
   chmod +x log_analyzer.py
   ```

## 📋 Scripts Overview

### 1. IOC Checker (`ioc_checker.py`)

Automatically checks IOCs against multiple threat intelligence APIs.

**Features:**
- Supports IP addresses, domains, URLs, and file hashes
- Rate-limited API calls to respect service limits
- Rich console output with progress bars
- JSON export for further analysis

**Usage:**
```bash
# Check a single IOC
python ioc_checker.py --ioc "192.168.1.1"

# Check multiple IOCs from file
python ioc_checker.py --file iocs.txt

# Save results to specific file
python ioc_checker.py --file iocs.txt --output results.json

# Verbose output
python ioc_checker.py --ioc "example.com" --verbose
```

**Sample IOC file format:**
```text
# Sample IOCs - one per line
192.168.1.1
malicious-domain.com
https://suspicious-url.com
d41d8cd98f00b204e9800998ecf8427e
```

### 2. Log Analyzer (`log_analyzer.py`)

Automates security log analysis and anomaly detection.

**Features:**
- Auto-detects log formats (syslog, Apache, Nginx, Windows Event, JSON)
- Identifies security patterns and anomalies
- Generates visualizations and reports
- Configurable thresholds for anomaly detection

**Usage:**
```bash
# Analyze log file with auto-detection
python log_analyzer.py access.log

# Specify log format
python log_analyzer.py security.log --format syslog

# Generate visualizations
python log_analyzer.py auth.log --visualize

# Save results to specific file
python log_analyzer.py logs.txt --output analysis.json
```

**Supported Log Formats:**
- **Syslog**: Standard system logs
- **Apache/Nginx**: Web server access logs
- **Windows Event**: Windows security events
- **JSON**: Structured log formats
- **Generic**: Auto-pattern detection

### 3. PowerShell Script (`security_automation.ps1`)

Windows-specific security automation and event analysis.

**Features:**
- Windows Event Log analysis
- System security status checks
- HTML report generation
- CSV export capabilities

**Usage:**
```powershell
# Analyze security events
.\security_automation.ps1 -Action events -Hours 48

# Check system security status
.\security_automation.ps1 -Action status

# Show help
.\security_automation.ps1 -Action help
```

**Actions:**
- `events`: Analyze security events and generate reports
- `status`: Check system security configuration
- `help`: Display usage information

### 4. Bash Script (`security_automation.sh`)

Linux/Unix security automation and system assessment.

**Features:**
- Authentication log analysis
- Security service status checks
- System security scoring
- HTML report generation

**Usage:**
```bash
# Analyze authentication logs
./security_automation.sh -a events -t 48

# Check system security status
./security_automation.sh -a status

# Show help
./security_automation.sh -a help
```

**Actions:**
- `events`: Analyze security logs and generate reports
- `status`: Check system security configuration
- `help`: Display usage information

## 🔧 Configuration

### Environment Variables

Create a `.env` file based on `env_example.txt`:

```bash
# API Keys
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
SHODAN_API_KEY=your_shodan_api_key_here

# Configuration
LOG_LEVEL=INFO
MAX_RETRIES=3
REQUEST_TIMEOUT=30
OUTPUT_DIR=./output
LOG_DIR=./logs

# Rate Limiting
VT_RATE_LIMIT=4
SHODAN_RATE_LIMIT=1
```

### Customization

- **Anomaly Thresholds**: Modify thresholds in `log_analyzer.py`
- **Security Patterns**: Add custom patterns in the scripts
- **Output Formats**: Customize report generation
- **API Limits**: Adjust rate limiting as needed

## 📊 Output and Reports

### File Structure
```
output/
├── ioc_results_YYYYMMDD_HHMMSS.json
├── log_analysis_YYYYMMDD_HHMMSS.json
├── security_report_YYYYMMDD_HHMMSS.html
├── auth_analysis_YYYYMMDD_HHMMSS.txt
└── visualizations/
    └── log_analysis_YYYYMMDD_HHMMSS_visualizations.png
```

### Report Types

1. **JSON Reports**: Structured data for programmatic analysis
2. **HTML Reports**: Human-readable reports with styling
3. **CSV Exports**: Data for spreadsheet analysis
4. **Visualizations**: Charts and graphs for trend analysis

## 🚨 Security Considerations

- **API Keys**: Never commit API keys to version control
- **Rate Limiting**: Respect API rate limits to avoid service disruption
- **Data Privacy**: Be mindful of sensitive information in logs
- **Network Access**: Some features require internet access for API calls

## 🔍 Use Cases

### For Security Analysts
- **Daily IOC Triage**: Quickly check multiple IOCs against threat intelligence
- **Log Review Automation**: Automate routine log analysis tasks
- **Incident Response**: Rapid assessment during security incidents
- **Compliance Reporting**: Generate security reports for audits

### For SOC Teams
- **Threat Hunting**: Identify patterns across multiple data sources
- **Alert Triage**: Automate initial investigation of security alerts
- **Trend Analysis**: Track security metrics over time
- **Team Collaboration**: Share standardized reports and findings

### For System Administrators
- **Security Posture Assessment**: Regular security health checks
- **Compliance Monitoring**: Automated compliance verification
- **Incident Documentation**: Generate incident reports automatically
- **Security Awareness**: Monitor and report on security trends

## 🛠️ Troubleshooting

### Common Issues

1. **API Key Errors**: Verify API keys are correctly set in `.env`
2. **Permission Denied**: Ensure scripts have execute permissions
3. **Module Not Found**: Install required Python packages
4. **Rate Limit Errors**: Adjust rate limiting settings

### Debug Mode

Enable verbose logging:
```bash
python ioc_checker.py --verbose
python log_analyzer.py --verbose
```

### Log Files

Check `security_automation.log` for detailed error information.

## 🤝 Contributing

1. **Fork the repository**
2. **Create a feature branch**
3. **Make your changes**
4. **Add tests if applicable**
5. **Submit a pull request**

## 📝 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🙏 Acknowledgments

- **VirusTotal**: For threat intelligence API
- **Shodan**: For internet intelligence API
- **Open Source Community**: For the libraries and tools used

## 📞 Support

For questions, issues, or contributions:
- Create an issue in the repository
- Review the troubleshooting section
- Check the documentation and examples

---

**Note**: These scripts are designed for security professionals and should be used responsibly. Always ensure you have proper authorization before running security tools on systems you don't own.
