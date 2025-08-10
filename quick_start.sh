#!/bin/bash

# Security Automation Scripts - Quick Start Guide
# This script helps you set up and test the security automation tools

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_color() {
    echo -e "${1}${2}${NC}"
}

print_color $BLUE "🔒 Security Automation Scripts - Quick Start"
echo

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    print_color $RED "❌ Python 3 is not installed. Please install Python 3.8+ first."
    exit 1
fi

print_color $GREEN "✅ Python 3 found: $(python3 --version)"

# Check if pip is installed
if ! command -v pip3 &> /dev/null; then
    print_color $RED "❌ pip3 is not installed. Please install pip3 first."
    exit 1
fi

print_color $GREEN "✅ pip3 found: $(pip3 --version)"

# Create necessary directories
print_color $YELLOW "📁 Creating necessary directories..."
mkdir -p output logs temp

# Install Python dependencies
print_color $YELLOW "📦 Installing Python dependencies..."
if [ -f "requirements.txt" ]; then
    pip3 install -r requirements.txt
    print_color $GREEN "✅ Dependencies installed successfully"
else
    print_color $RED "❌ requirements.txt not found. Please create it first."
    exit 1
fi

# Check if .env file exists
if [ ! -f ".env" ]; then
    print_color $YELLOW "⚠️  .env file not found. Creating from template..."
    if [ -f "env_example.txt" ]; then
        cp env_example.txt .env
        print_color $YELLOW "📝 Please edit .env file with your API keys:"
        print_color $YELLOW "   - VIRUSTOTAL_API_KEY"
        print_color $YELLOW "   - SHODAN_API_KEY"
    else
        print_color $RED "❌ env_example.txt not found. Please create it first."
        exit 1
    fi
else
    print_color $GREEN "✅ .env file found"
fi

# Test Python scripts
print_color $YELLOW "🧪 Testing Python scripts..."

# Test IOC Checker
print_color $BLUE "Testing IOC Checker..."
if python3 ioc_checker.py --help &> /dev/null; then
    print_color $GREEN "✅ IOC Checker script working"
else
    print_color $RED "❌ IOC Checker script failed"
fi

# Test Log Analyzer
print_color $BLUE "Testing Log Analyzer..."
if python3 log_analyzer.py --help &> /dev/null; then
    print_color $GREEN "✅ Log Analyzer script working"
else
    print_color $RED "❌ Log Analyzer script failed"
fi

# Test with sample data
print_color $YELLOW "🧪 Testing with sample data..."

# Test IOC Checker with sample IOCs
if [ -f "sample_iocs.txt" ]; then
    print_color $BLUE "Testing IOC Checker with sample data..."
    python3 ioc_checker.py --file sample_iocs.txt --output test_ioc_results.json --verbose
    if [ -f "test_ioc_results.json" ]; then
        print_color $GREEN "✅ IOC Checker test completed successfully"
    else
        print_color $RED "❌ IOC Checker test failed"
    fi
fi

# Test Log Analyzer with sample logs
if [ -f "sample_auth.log" ]; then
    print_color $BLUE "Testing Log Analyzer with sample data..."
    python3 log_analyzer.py sample_auth.log --output test_log_results.json --visualize --verbose
    if [ -f "test_log_results.json" ]; then
        print_color $GREEN "✅ Log Analyzer test completed successfully"
    else
        print_color $RED "❌ Log Analyzer test failed"
    fi
fi

# Check PowerShell and Bash scripts
print_color $YELLOW "🔍 Checking script permissions..."

# Make Bash script executable
if [ -f "security_automation.sh" ]; then
    chmod +x security_automation.sh
    print_color $GREEN "✅ Bash script made executable"
fi

# Check PowerShell script
if [ -f "security_automation.ps1" ]; then
    print_color $GREEN "✅ PowerShell script found"
fi

print_color $GREEN "🎉 Quick start completed successfully!"
echo
print_color $BLUE "📚 Next steps:"
echo "1. Edit .env file with your API keys"
echo "2. Customize config.yaml if needed"
echo "3. Run the scripts with your own data:"
echo "   - python3 ioc_checker.py --ioc 'suspicious-domain.com'"
echo "   - python3 log_analyzer.py /var/log/auth.log"
echo "   - ./security_automation.sh -a events -l /var/log/auth.log"
echo "   - powershell -ExecutionPolicy Bypass -File security_automation.ps1 -Action events"
echo
print_color $BLUE "📖 For detailed usage, see README.md"
echo
print_color $YELLOW "⚠️  Remember to use these tools responsibly and only on systems you own or have permission to test."
