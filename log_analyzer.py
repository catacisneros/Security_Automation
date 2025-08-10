#!/usr/bin/env python3
"""
Security Automation Script - Log Analyzer
Automates pulling recent security logs and highlighting anomalies
"""

import os
import sys
import json
import re
import logging
import argparse
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from collections import defaultdict, Counter
import pandas as pd
import numpy as np
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn
import matplotlib.pyplot as plt
import seaborn as sns

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('security_automation.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

class LogAnalyzer:
    """Main log analysis class for security automation"""
    
    def __init__(self):
        self.console = Console()
        self.output_dir = Path(os.getenv('OUTPUT_DIR', './output'))
        self.output_dir.mkdir(exist_ok=True)
        
        # Common security log patterns
        self.security_patterns = {
            'failed_login': [
                r'Failed login attempt',
                r'Authentication failed',
                r'Invalid credentials',
                r'Login failure'
            ],
            'brute_force': [
                r'Multiple failed attempts',
                r'Brute force attempt',
                r'Account lockout',
                r'Too many failed logins'
            ],
            'suspicious_activity': [
                r'Unusual access pattern',
                r'Suspicious behavior',
                r'Anomalous activity',
                r'Unusual traffic'
            ],
            'malware_detected': [
                r'Malware detected',
                r'Virus found',
                r'Threat detected',
                r'Suspicious file'
            ],
            'network_scan': [
                r'Port scan detected',
                r'Network reconnaissance',
                r'Multiple connection attempts',
                r'Bulk connection'
            ]
        }
        
        # Thresholds for anomaly detection
        self.anomaly_thresholds = {
            'failed_logins_per_hour': 10,
            'failed_logins_per_ip': 5,
            'connections_per_minute': 100,
            'unique_ips_per_hour': 50,
            'error_rate_threshold': 0.1  # 10%
        }
    
    def parse_log_line(self, line: str, log_format: str = 'auto') -> Dict[str, Any]:
        """Parse a single log line into structured data"""
        if log_format == 'auto':
            log_format = self._detect_log_format(line)
        
        try:
            if log_format == 'syslog':
                return self._parse_syslog(line)
            elif log_format == 'apache':
                return self._parse_apache(line)
            elif log_format == 'nginx':
                return self._parse_nginx(line)
            elif log_format == 'windows_event':
                return self._parse_windows_event(line)
            elif log_format == 'json':
                return self._parse_json(line)
            else:
                return self._parse_generic(line)
        except Exception as e:
            logger.debug(f"Error parsing line: {e}")
            return {'raw_line': line, 'parse_error': str(e)}
    
    def _detect_log_format(self, line: str) -> str:
        """Auto-detect log format based on line content"""
        if line.startswith('{') and line.endswith('}'):
            return 'json'
        elif re.match(r'^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}', line):
            return 'syslog'
        elif re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', line):
            return 'apache'
        elif 'EventID' in line or 'EventRecordID' in line:
            return 'windows_event'
        else:
            return 'generic'
    
    def _parse_syslog(self, line: str) -> Dict[str, Any]:
        """Parse syslog format logs"""
        # Example: Jan 15 10:30:45 hostname program[pid]: message
        pattern = r'^(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+)\[(\d+)\]:\s*(.*)'
        match = re.match(pattern, line)
        
        if match:
            month, day, time, hostname, program, pid, message = match.groups()
            return {
                'timestamp': f"{datetime.now().year} {month} {day} {time}",
                'hostname': hostname,
                'program': program,
                'pid': pid,
                'message': message,
                'raw_line': line
            }
        return {'raw_line': line, 'parse_error': 'syslog format not matched'}
    
    def _parse_apache(self, line: str) -> Dict[str, Any]:
        """Parse Apache access log format"""
        # Example: 192.168.1.1 - - [15/Jan/2024:10:30:45 +0000] "GET / HTTP/1.1" 200 1234
        pattern = r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d+) (\d+)'
        match = re.match(pattern, line)
        
        if match:
            ip, timestamp, request, status, bytes_sent = match.groups()
            return {
                'ip': ip,
                'timestamp': timestamp,
                'request': request,
                'status': int(status),
                'bytes_sent': int(bytes_sent),
                'raw_line': line
            }
        return {'raw_line': line, 'parse_error': 'apache format not matched'}
    
    def _parse_nginx(self, line: str) -> Dict[str, Any]:
        """Parse Nginx access log format"""
        # Similar to Apache but may have different format
        return self._parse_apache(line)
    
    def _parse_windows_event(self, line: str) -> Dict[str, Any]:
        """Parse Windows Event Log format"""
        # Extract EventID and other relevant fields
        event_id_match = re.search(r'EventID[:\s]+(\d+)', line)
        if event_id_match:
            event_id = int(event_id_match.group(1))
            return {
                'event_id': event_id,
                'raw_line': line,
                'timestamp': datetime.now().isoformat()
            }
        return {'raw_line': line, 'parse_error': 'windows event format not matched'}
    
    def _parse_json(self, line: str) -> Dict[str, Any]:
        """Parse JSON formatted logs"""
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            return {'raw_line': line, 'parse_error': 'invalid JSON'}
    
    def _parse_generic(self, line: str) -> Dict[str, Any]:
        """Parse generic log lines"""
        # Try to extract IP addresses, timestamps, and common patterns
        result = {'raw_line': line}
        
        # Extract IP addresses
        ip_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        ips = re.findall(ip_pattern, line)
        if ips:
            result['ips'] = ips
        
        # Extract timestamps
        timestamp_patterns = [
            r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}',
            r'\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}',
            r'\d{2}:\d{2}:\d{2}'
        ]
        
        for pattern in timestamp_patterns:
            timestamps = re.findall(pattern, line)
            if timestamps:
                result['timestamps'] = timestamps
                break
        
        return result
    
    def analyze_log_file(self, file_path: str, log_format: str = 'auto', 
                        time_range: Optional[Tuple[datetime, datetime]] = None) -> Dict[str, Any]:
        """Analyze a log file for security events and anomalies"""
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Log file not found: {file_path}")
        
        self.console.print(f"[green]Analyzing log file: {file_path}[/green]")
        
        parsed_logs = []
        security_events = defaultdict(list)
        statistics = defaultdict(int)
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            self.console.print(f"[blue]Processing {len(lines)} log lines...[/blue]")
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console
            ) as progress:
                task = progress.add_task("Parsing logs...", total=len(lines))
                
                for line_num, line in enumerate(lines, 1):
                    progress.update(task, description=f"Line {line_num}/{len(lines)}")
                    
                    line = line.strip()
                    if not line:
                        continue
                    
                    # Parse the log line
                    parsed = self.parse_log_line(line, log_format)
                    parsed['line_number'] = line_num
                    parsed_logs.append(parsed)
                    
                    # Check for security patterns
                    for event_type, patterns in self.security_patterns.items():
                        for pattern in patterns:
                            if re.search(pattern, line, re.IGNORECASE):
                                security_events[event_type].append({
                                    'line_number': line_num,
                                    'line': line,
                                    'parsed': parsed,
                                    'pattern': pattern
                                })
                                statistics[f'{event_type}_count'] += 1
                    
                    # Basic statistics
                    if 'ip' in parsed:
                        statistics['unique_ips'].add(parsed['ip'])
                    if 'status' in parsed:
                        statistics['status_codes'][parsed['status']] += 1
                    
                    progress.advance(task)
            
            # Convert sets to counts for JSON serialization
            statistics['unique_ips'] = len(statistics['unique_ips'])
            
            # Detect anomalies
            anomalies = self._detect_anomalies(parsed_logs, security_events, statistics)
            
            analysis_result = {
                'file_path': file_path,
                'analysis_timestamp': datetime.now().isoformat(),
                'total_lines': len(lines),
                'parsed_logs': len(parsed_logs),
                'security_events': dict(security_events),
                'statistics': dict(statistics),
                'anomalies': anomalies,
                'summary': self._generate_summary(security_events, anomalies)
            }
            
            return analysis_result
            
        except Exception as e:
            logger.error(f"Error analyzing log file: {e}")
            raise
    
    def _detect_anomalies(self, parsed_logs: List[Dict], security_events: Dict, 
                          statistics: Dict) -> List[Dict]:
        """Detect anomalies in the log data"""
        anomalies = []
        
        # Time-based analysis
        if parsed_logs:
            # Group logs by hour
            hourly_stats = defaultdict(lambda: defaultdict(int))
            for log in parsed_logs:
                if 'timestamp' in log:
                    try:
                        # Try to parse timestamp
                        if isinstance(log['timestamp'], str):
                            dt = datetime.fromisoformat(log['timestamp'].replace('Z', '+00:00'))
                        else:
                            dt = log['timestamp']
                        
                        hour_key = dt.replace(minute=0, second=0, microsecond=0)
                        hourly_stats[hour_key]['total_events'] += 1
                        
                        if 'ip' in log:
                            hourly_stats[hour_key]['unique_ips'].add(log['ip'])
                        
                        # Count failed logins per hour
                        if any('failed_login' in event_type for event_type in security_events.keys()):
                            hourly_stats[hour_key]['failed_logins'] += 1
                    
                    except Exception as e:
                        logger.debug(f"Error parsing timestamp: {e}")
            
            # Check for anomalies in hourly patterns
            for hour, stats in hourly_stats.items():
                if stats['failed_logins'] > self.anomaly_thresholds['failed_logins_per_hour']:
                    anomalies.append({
                        'type': 'high_failed_logins',
                        'timestamp': hour.isoformat(),
                        'value': stats['failed_logins'],
                        'threshold': self.anomaly_thresholds['failed_logins_per_hour'],
                        'description': f"High number of failed logins in hour: {stats['failed_logins']}"
                    })
                
                if len(stats['unique_ips']) > self.anomaly_thresholds['unique_ips_per_hour']:
                    anomalies.append({
                        'type': 'high_unique_ips',
                        'timestamp': hour.isoformat(),
                        'value': len(stats['unique_ips']),
                        'threshold': self.anomaly_thresholds['unique_ips_per_hour'],
                        'description': f"High number of unique IPs in hour: {len(stats['unique_ips'])}"
                    })
        
        # IP-based analysis
        ip_failed_logins = defaultdict(int)
        for event_type, events in security_events.items():
            if 'failed_login' in event_type:
                for event in events:
                    if 'ip' in event['parsed']:
                        ip_failed_logins[event['parsed']['ip']] += 1
        
        for ip, count in ip_failed_logins.items():
            if count > self.anomaly_thresholds['failed_logins_per_ip']:
                anomalies.append({
                    'type': 'ip_brute_force',
                    'ip': ip,
                    'value': count,
                    'threshold': self.anomaly_thresholds['failed_logins_per_ip'],
                    'description': f"IP {ip} has {count} failed login attempts"
                })
        
        # Status code analysis
        if 'status_codes' in statistics:
            total_requests = sum(statistics['status_codes'].values())
            error_requests = sum(count for status, count in statistics['status_codes'].items() if status >= 400)
            
            if total_requests > 0:
                error_rate = error_requests / total_requests
                if error_rate > self.anomaly_thresholds['error_rate_threshold']:
                    anomalies.append({
                        'type': 'high_error_rate',
                        'value': error_rate,
                        'threshold': self.anomaly_thresholds['error_rate_threshold'],
                        'description': f"High error rate: {error_rate:.2%}"
                    })
        
        return anomalies
    
    def _generate_summary(self, security_events: Dict, anomalies: List[Dict]) -> Dict[str, Any]:
        """Generate a summary of the analysis"""
        total_security_events = sum(len(events) for events in security_events.values())
        
        summary = {
            'total_security_events': total_security_events,
            'event_types_found': list(security_events.keys()),
            'anomalies_detected': len(anomalies),
            'risk_level': 'LOW'
        }
        
        # Determine risk level
        if total_security_events > 100 or len(anomalies) > 5:
            summary['risk_level'] = 'HIGH'
        elif total_security_events > 50 or len(anomalies) > 2:
            summary['risk_level'] = 'MEDIUM'
        
        return summary
    
    def display_analysis_results(self, results: Dict[str, Any]):
        """Display analysis results in a formatted way"""
        # Summary panel
        summary = results['summary']
        summary_text = Text()
        summary_text.append(f"Risk Level: ", style="bold")
        if summary['risk_level'] == 'HIGH':
            summary_text.append(summary['risk_level'], style="bold red")
        elif summary['risk_level'] == 'MEDIUM':
            summary_text.append(summary['risk_level'], style="bold yellow")
        else:
            summary_text.append(summary['risk_level'], style="bold green")
        
        summary_text.append(f"\nTotal Security Events: {summary['total_security_events']}")
        summary_text.append(f"\nAnomalies Detected: {summary['anomalies_detected']}")
        
        summary_panel = Panel(summary_text, title="Analysis Summary", border_style="blue")
        self.console.print(summary_panel)
        
        # Security events table
        if results['security_events']:
            events_table = Table(title="Security Events Detected", show_header=True, header_style="bold magenta")
            events_table.add_column("Event Type", style="cyan")
            events_table.add_column("Count", style="green")
            events_table.add_column("Examples", style="yellow")
            
            for event_type, events in results['security_events'].items():
                count = len(events)
                examples = [event['line'][:50] + "..." if len(event['line']) > 50 else event['line'] 
                           for event in events[:3]]
                examples_str = "\n".join(examples)
                
                events_table.add_row(event_type, str(count), examples_str)
            
            self.console.print(events_table)
        
        # Anomalies table
        if results['anomalies']:
            anomalies_table = Table(title="Anomalies Detected", show_header=True, header_style="bold red")
            anomalies_table.add_column("Type", style="cyan")
            anomalies_table.add_column("Description", style="yellow")
            anomalies_table.add_column("Value", style="green")
            anomalies_table.add_column("Threshold", style="red")
            
            for anomaly in results['anomalies']:
                anomalies_table.add_row(
                    anomaly['type'],
                    anomaly['description'],
                    str(anomaly.get('value', 'N/A')),
                    str(anomaly.get('threshold', 'N/A'))
                )
            
            self.console.print(anomalies_table)
    
    def save_results(self, results: Dict[str, Any], filename: str = None):
        """Save analysis results to JSON file"""
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"log_analysis_{timestamp}.json"
        
        filepath = self.output_dir / filename
        
        try:
            with open(filepath, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            
            self.console.print(f"[green]Results saved to: {filepath}[/green]")
            
        except Exception as e:
            self.console.print(f"[red]Error saving results: {e}[/red]")
    
    def generate_visualizations(self, results: Dict[str, Any], filename_prefix: str = None):
        """Generate visualizations of the analysis results"""
        if not filename_prefix:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename_prefix = f"log_analysis_{timestamp}"
        
        try:
            # Set style for better-looking plots
            plt.style.use('seaborn-v0_8')
            
            # Create figure with subplots
            fig, axes = plt.subplots(2, 2, figsize=(15, 10))
            fig.suptitle('Log Analysis Visualizations', fontsize=16)
            
            # 1. Security events by type
            if results['security_events']:
                event_types = list(results['security_events'].keys())
                event_counts = [len(results['security_events'][et]) for et in event_types]
                
                axes[0, 0].bar(event_types, event_counts, color='skyblue', edgecolor='navy')
                axes[0, 0].set_title('Security Events by Type')
                axes[0, 0].set_ylabel('Count')
                axes[0, 0].tick_params(axis='x', rotation=45)
            
            # 2. Status code distribution (if available)
            if 'statistics' in results and 'status_codes' in results['statistics']:
                status_codes = list(results['statistics']['status_codes'].keys())
                counts = list(results['statistics']['status_codes'].values())
                
                axes[0, 1].pie(counts, labels=status_codes, autopct='%1.1f%%', startangle=90)
                axes[0, 1].set_title('HTTP Status Code Distribution')
            
            # 3. Anomalies timeline (if available)
            if results['anomalies']:
                anomaly_types = [a['type'] for a in results['anomalies']]
                anomaly_counts = Counter(anomaly_types)
                
                axes[1, 0].bar(anomaly_counts.keys(), anomaly_counts.values(), color='lightcoral', edgecolor='darkred')
                axes[1, 0].set_title('Anomalies by Type')
                axes[1, 0].set_ylabel('Count')
                axes[1, 0].tick_params(axis='x', rotation=45)
            
            # 4. Risk level indicator
            risk_levels = ['LOW', 'MEDIUM', 'HIGH']
            risk_colors = ['green', 'orange', 'red']
            risk_values = [1 if results['summary']['risk_level'] == level else 0 for level in risk_levels]
            
            axes[1, 1].bar(risk_levels, risk_values, color=risk_colors, alpha=0.7)
            axes[1, 1].set_title('Risk Level Assessment')
            axes[1, 1].set_ylabel('Risk Level')
            
            # Adjust layout and save
            plt.tight_layout()
            plot_filepath = self.output_dir / f"{filename_prefix}_visualizations.png"
            plt.savefig(plot_filepath, dpi=300, bbox_inches='tight')
            plt.close()
            
            self.console.print(f"[green]Visualizations saved to: {plot_filepath}[/green]")
            
        except Exception as e:
            logger.error(f"Error generating visualizations: {e}")
            self.console.print(f"[red]Error generating visualizations: {e}[/red]")

def main():
    """Main function"""
    parser = argparse.ArgumentParser(description="Security Automation - Log Analyzer")
    parser.add_argument("log_file", help="Path to the log file to analyze")
    parser.add_argument("--format", "-f", choices=['auto', 'syslog', 'apache', 'nginx', 'windows_event', 'json', 'generic'],
                       default='auto', help="Log format (default: auto-detect)")
    parser.add_argument("--output", "-o", help="Output filename for results")
    parser.add_argument("--visualize", "-v", action="store_true", help="Generate visualizations")
    parser.add_argument("--verbose", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Initialize log analyzer
    analyzer = LogAnalyzer()
    
    try:
        # Analyze the log file
        results = analyzer.analyze_log_file(args.log_file, args.format)
        
        # Display results
        analyzer.display_analysis_results(results)
        
        # Save results
        analyzer.save_results(results, args.output)
        
        # Generate visualizations if requested
        if args.visualize:
            analyzer.generate_visualizations(results, args.output)
        
        # Print final summary
        analyzer.console.print(f"\n[bold green]Analysis complete![/bold green]")
        analyzer.console.print(f"Log file: {args.log_file}")
        analyzer.console.print(f"Total lines processed: {results['total_lines']}")
        analyzer.console.print(f"Security events found: {results['summary']['total_security_events']}")
        analyzer.console.print(f"Anomalies detected: {results['summary']['anomalies_detected']}")
        
    except Exception as e:
        analyzer.console.print(f"[red]Error during analysis: {e}[/red]")
        logger.error(f"Analysis failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
