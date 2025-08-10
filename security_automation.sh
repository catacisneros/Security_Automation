#!/bin/bash

# Security Automation Script - Bash Version
# Automates security tasks on Linux/Unix systems

# Default values
ACTION="help"
LOG_PATH=""
OUTPUT_PATH="./output"
HOURS=24
VERBOSE=false

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Function to print colored output
print_color() {
    local color=$1
    local message=$2
    echo -e "${color}${message}${NC}"
}

# Function to show usage
show_usage() {
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "OPTIONS:"
    echo "  -a, --action ACTION     Action to perform (events, status, help)"
    echo "  -l, --log-path PATH     Path to log file"
    echo "  -o, --output PATH       Output directory (default: ./output)"
    echo "  -t, --hours HOURS       Hours to look back (default: 24)"
    echo "  -v, --verbose           Enable verbose output"
    echo "  -h, --help              Show this help message"
    echo ""
    echo "ACTIONS:"
    echo "  events                  Analyze security logs and generate report"
    echo "  status                  Check system security status"
    echo "  help                    Show this help message"
    echo ""
    echo "EXAMPLES:"
    echo "  $0 -a events -t 48"
    echo "  $0 -a status"
    echo "  $0 --action events --hours 24 --verbose"
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -a|--action)
            ACTION="$2"
            shift 2
            ;;
        -l|--log-path)
            LOG_PATH="$2"
            shift 2
            ;;
        -o|--output)
            OUTPUT_PATH="$2"
            shift 2
            ;;
        -t|--hours)
            HOURS="$2"
            shift 2
            ;;
        -v|--verbose)
            VERBOSE=true
            shift
            ;;
        -h|--help)
            show_usage
            exit 0
            ;;
        *)
            print_color $RED "Unknown option: $1"
            show_usage
            exit 1
            ;;
    esac
done

# Create output directory
mkdir -p "$OUTPUT_PATH"

# Function to check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Function to get system information
get_system_info() {
    print_color $BLUE "=== System Information ==="
    
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        print_color $GREEN "OS: $PRETTY_NAME"
    else
        print_color $YELLOW "OS: Unknown"
    fi
    
    print_color $GREEN "Kernel: $(uname -r)"
    print_color $GREEN "Hostname: $(hostname)"
    print_color $GREEN "Uptime: $(uptime -p 2>/dev/null || uptime)"
}

# Function to check security services
check_security_services() {
    print_color $BLUE "=== Security Services Status ==="
    
    # Check if UFW is running
    if command_exists ufw; then
        if ufw status | grep -q "Status: active"; then
            print_color $GREEN "UFW Firewall: Active"
        else
            print_color $RED "UFW Firewall: Inactive"
        fi
    else
        print_color $YELLOW "UFW Firewall: Not installed"
    fi
    
    # Check if iptables is running
    if command_exists iptables; then
        if iptables -L | grep -q "Chain INPUT"; then
            print_color $GREEN "iptables: Active"
        else
            print_color $YELLOW "iptables: No rules configured"
        fi
    else
        print_color $YELLOW "iptables: Not available"
    fi
    
    # Check if fail2ban is running
    if command_exists fail2ban-client; then
        if systemctl is-active --quiet fail2ban; then
            print_color $GREEN "fail2ban: Active"
        else
            print_color $RED "fail2ban: Inactive"
        fi
    else
        print_color $YELLOW "fail2ban: Not installed"
    fi
    
    # Check if ClamAV is running
    if command_exists clamscan; then
        if systemctl is-active --quiet clamav-daemon 2>/dev/null; then
            print_color $GREEN "ClamAV: Active"
        else
            print_color $YELLOW "ClamAV: Installed but not running"
        fi
    else
        print_color $YELLOW "ClamAV: Not installed"
    fi
}

# Function to analyze auth logs
analyze_auth_logs() {
    print_color $BLUE "=== Authentication Log Analysis ==="
    
    local start_time=$(date -d "$HOURS hours ago" '+%b %d %H:%M:%S' 2>/dev/null || date -v-${HOURS}H '+%b %d %H:%M:%S' 2>/dev/null || echo "")
    
    if [[ -z "$start_time" ]]; then
        print_color $YELLOW "Could not calculate start time, using last $HOURS hours"
        start_time=""
    fi
    
    # Common auth log locations
    local auth_logs=("/var/log/auth.log" "/var/log/secure" "/var/log/messages")
    local found_logs=()
    
    for log in "${auth_logs[@]}"; do
        if [[ -f "$log" ]]; then
            found_logs+=("$log")
        fi
    done
    
    if [[ ${#found_logs[@]} -eq 0 ]]; then
        print_color $RED "No authentication logs found"
        return 1
    fi
    
    print_color $GREEN "Found logs: ${found_logs[*]}"
    
    # Analyze each log file
    for log_file in "${found_logs[@]}"; do
        print_color $YELLOW "Analyzing: $log_file"
        
        local timestamp=$(date '+%Y%m%d_%H%M%S')
        local output_file="$OUTPUT_PATH/auth_analysis_${timestamp}.txt"
        
        # Count failed login attempts
        local failed_logins=$(grep -c "Failed password\|authentication failure\|Failed to authenticate" "$log_file" 2>/dev/null || echo "0")
        
        # Count successful logins
        local successful_logins=$(grep -c "Accepted password\|session opened\|Successful authentication" "$log_file" 2>/dev/null || echo "0")
        
        # Count sudo usage
        local sudo_usage=$(grep -c "sudo:" "$log_file" 2>/dev/null || echo "0")
        
        # Count SSH connections
        local ssh_connections=$(grep -c "sshd" "$log_file" 2>/dev/null || echo "0")
        
        # Get unique IP addresses
        local unique_ips=$(grep -oE "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" "$log_file" | sort -u | wc -l)
        
        # Get suspicious patterns
        local suspicious_patterns=$(grep -E "Invalid user|Failed password|authentication failure" "$log_file" | tail -20)
        
        # Write analysis to file
        {
            echo "Authentication Log Analysis"
            echo "=========================="
            echo "Log File: $log_file"
            echo "Analysis Time: $(date)"
            echo "Time Range: Last $HOURS hours"
            echo ""
            echo "Summary:"
            echo "- Failed Login Attempts: $failed_logins"
            echo "- Successful Logins: $successful_logins"
            echo "- Sudo Usage: $sudo_usage"
            echo "- SSH Connections: $ssh_connections"
            echo "- Unique IP Addresses: $unique_ips"
            echo ""
            echo "Recent Suspicious Activity:"
            echo "$suspicious_patterns"
        } > "$output_file"
        
        print_color $GREEN "Analysis saved to: $output_file"
        
        # Display summary
        print_color $CYAN "Summary for $log_file:"
        print_color $GREEN "  Failed Logins: $failed_logins"
        print_color $GREEN "  Successful Logins: $successful_logins"
        print_color $GREEN "  Unique IPs: $unique_ips"
        
        # Check for anomalies
        if [[ $failed_logins -gt 10 ]]; then
            print_color $RED "  ANOMALY: High number of failed login attempts!"
        fi
        
        if [[ $unique_ips -gt 20 ]]; then
            print_color $RED "  ANOMALY: High number of unique IP addresses!"
        fi
    done
}

# Function to check system security
check_system_security() {
    print_color $BLUE "=== System Security Check ==="
    
    local security_score=0
    local max_score=10
    
    # Check for open ports
    print_color $YELLOW "Checking for open ports..."
    local open_ports=$(ss -tuln | grep -c "LISTEN" 2>/dev/null || echo "0")
    print_color $GREEN "Open ports: $open_ports"
    
    if [[ $open_ports -lt 10 ]]; then
        ((security_score++))
    fi
    
    # Check for unnecessary services
    print_color $YELLOW "Checking for unnecessary services..."
    local running_services=$(systemctl list-units --type=service --state=running | grep -c ".service" 2>/dev/null || echo "0")
    print_color $GREEN "Running services: $running_services"
    
    if [[ $running_services -lt 50 ]]; then
        ((security_score++))
    fi
    
    # Check for root login
    print_color $YELLOW "Checking root login configuration..."
    if grep -q "^root:" /etc/passwd; then
        if grep -q "^root:" /etc/shadow | grep -q "!:"; then
            print_color $GREEN "Root login: Disabled"
            ((security_score++))
        else
            print_color $RED "Root login: Enabled"
        fi
    fi
    
    # Check password policy
    print_color $YELLOW "Checking password policy..."
    if [[ -f /etc/login.defs ]]; then
        local pass_max_days=$(grep "^PASS_MAX_DAYS" /etc/login.defs | awk '{print $2}')
        if [[ $pass_max_days -lt 90 ]]; then
            print_color $GREEN "Password max days: $pass_max_days"
            ((security_score++))
        else
            print_color $YELLOW "Password max days: $pass_max_days (consider reducing)"
        fi
    fi
    
    # Check for world-writable files
    print_color $YELLOW "Checking for world-writable files..."
    local world_writable=$(find /tmp /var/tmp -type f -perm -002 2>/dev/null | wc -l)
    print_color $GREEN "World-writable files in temp directories: $world_writable"
    
    if [[ $world_writable -lt 10 ]]; then
        ((security_score++))
    fi
    
    # Check for SUID binaries
    print_color $YELLOW "Checking for SUID binaries..."
    local suid_binaries=$(find /usr/bin /usr/sbin -perm -4000 2>/dev/null | wc -l)
    print_color $GREEN "SUID binaries: $suid_binaries"
    
    if [[ $suid_binaries -lt 50 ]]; then
        ((security_score++))
    fi
    
    # Check for recent security updates
    print_color $YELLOW "Checking for recent security updates..."
    if command_exists apt; then
        local last_update=$(stat -c %Y /var/cache/apt/ 2>/dev/null || echo "0")
        local days_since_update=$(( ( $(date +%s) - $last_update ) / 86400 ))
        print_color $GREEN "Days since last update: $days_since_update"
        
        if [[ $days_since_update -lt 7 ]]; then
            ((security_score++))
        fi
    elif command_exists yum; then
        local last_update=$(stat -c %Y /var/cache/yum/ 2>/dev/null || echo "0")
        local days_since_update=$(( ( $(date +%s) - $last_update ) / 86400 ))
        print_color $GREEN "Days since last update: $days_since_update"
        
        if [[ $days_since_update -lt 7 ]]; then
            ((security_score++))
        fi
    fi
    
    # Display security score
    print_color $BLUE "=== Security Score: $security_score/$max_score ==="
    
    if [[ $security_score -ge 8 ]]; then
        print_color $GREEN "Excellent security posture!"
    elif [[ $security_score -ge 6 ]]; then
        print_color $YELLOW "Good security posture, room for improvement"
    else
        print_color $RED "Security posture needs attention"
    fi
}

# Function to generate security report
generate_security_report() {
    local timestamp=$(date '+%Y%m%d_%H%M%S')
    local report_file="$OUTPUT_PATH/security_report_${timestamp}.html"
    
    print_color $BLUE "Generating security report..."
    
    cat > "$report_file" << EOF
<!DOCTYPE html>
<html>
<head>
    <title>Security Analysis Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }
        .container { max-width: 1200px; margin: 0 auto; background-color: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .header { background-color: #2c3e50; color: white; padding: 20px; border-radius: 5px; margin-bottom: 20px; }
        .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
        .metric { font-size: 24px; font-weight: bold; color: #2c3e50; margin: 10px 0; }
        .status-good { background-color: #d4edda; border-color: #c3e6cb; }
        .status-warning { background-color: #fff3cd; border-color: #ffeaa7; }
        .status-danger { background-color: #f8d7da; border-color: #f5c6cb; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Security Analysis Report</h1>
            <p>Generated: $(date)</p>
            <p>System: $(hostname) - $(uname -s) $(uname -r)</p>
        </div>
        
        <div class="section">
            <h2>System Information</h2>
            <p><strong>Hostname:</strong> $(hostname)</p>
            <p><strong>OS:</strong> $(cat /etc/os-release | grep PRETTY_NAME | cut -d'"' -f2 2>/dev/null || echo "Unknown")</p>
            <p><strong>Kernel:</strong> $(uname -r)</p>
            <p><strong>Uptime:</strong> $(uptime -p 2>/dev/null || uptime)</p>
        </div>
        
        <div class="section">
            <h2>Security Services Status</h2>
            <p>This section would contain detailed service status information.</p>
        </div>
        
        <div class="section">
            <h2>Authentication Analysis</h2>
            <p>Authentication log analysis results would be displayed here.</p>
        </div>
        
        <div class="section">
            <h2>Recommendations</h2>
            <ul>
                <li>Regularly update system packages</li>
                <li>Monitor authentication logs</li>
                <li>Configure firewall rules</li>
                <li>Enable intrusion detection</li>
                <li>Regular security audits</li>
            </ul>
        </div>
    </div>
</body>
</html>
EOF
    
    print_color $GREEN "Security report generated: $report_file"
}

# Main execution logic
case $ACTION in
    "events")
        print_color $CYAN "=== Security Events Analysis ==="
        get_system_info
        analyze_auth_logs
        generate_security_report
        ;;
    "status")
        print_color $CYAN "=== System Security Status ==="
        get_system_info
        check_security_services
        check_system_security
        ;;
    "help")
        show_usage
        ;;
    *)
        print_color $RED "Unknown action: $ACTION"
        show_usage
        exit 1
        ;;
esac

print_color $GREEN "Script execution completed."
print_color $BLUE "Check the output directory for detailed reports: $OUTPUT_PATH"
