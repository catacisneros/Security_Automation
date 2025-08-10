#!/usr/bin/env python3
"""
Security Automation Script - IOC Checker
Automates IOC checking against VirusTotal and Shodan APIs
"""

import os
import sys
import json
import time
import logging
import argparse
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import requests
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.panel import Panel
from rich.text import Text
from virus_total_apis import PublicApi
import shodan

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

class IOCChecker:
    """Main IOC checking class that integrates with multiple threat intelligence APIs"""
    
    def __init__(self):
        self.console = Console()
        self.vt_api_key = os.getenv('VIRUSTOTAL_API_KEY')
        self.shodan_api_key = os.getenv('SHODAN_API_KEY')
        
        if not self.vt_api_key:
            logger.warning("VirusTotal API key not found. VT checks will be skipped.")
        if not self.shodan_api_key:
            logger.warning("Shodan API key not found. Shodan checks will be skipped.")
        
        # Initialize API clients
        self.vt_client = None
        self.shodan_client = None
        
        if self.vt_api_key:
            try:
                self.vt_client = PublicApi(self.vt_api_key)
                logger.info("VirusTotal client initialized successfully")
            except Exception as e:
                logger.error(f"Failed to initialize VirusTotal client: {e}")
        
        if self.shodan_api_key:
            try:
                self.shodan_client = shodan.Shodan(self.shodan_api_key)
                logger.info("Shodan client initialized successfully")
            except Exception as e:
                logger.error(f"Failed to initialize Shodan client: {e}")
        
        # Create output directories
        self.output_dir = Path(os.getenv('OUTPUT_DIR', './output'))
        self.output_dir.mkdir(exist_ok=True)
        
        # Rate limiting
        self.vt_last_request = 0
        self.shodan_last_request = 0
    
    def check_virustotal(self, ioc: str, ioc_type: str) -> Dict:
        """Check IOC against VirusTotal API"""
        if not self.vt_client:
            return {"error": "VirusTotal client not available"}
        
        # Rate limiting: 4 requests per minute
        current_time = time.time()
        if current_time - self.vt_last_request < 15:  # 15 seconds between requests
            time.sleep(15 - (current_time - self.vt_last_request))
        
        try:
            if ioc_type == "ip":
                response = self.vt_client.get_ip_report(ioc)
            elif ioc_type == "domain":
                response = self.vt_client.get_domain_report(ioc)
            elif ioc_type == "hash":
                response = self.vt_client.get_file_report(ioc)
            elif ioc_type == "url":
                response = self.vt_client.get_url_report(ioc)
            else:
                return {"error": f"Unsupported IOC type: {ioc_type}"}
            
            # Handle API errors
            if not response:
                return {"error": "No response from VirusTotal API", "ioc": ioc, "type": ioc_type, "source": "VirusTotal"}
            
            self.vt_last_request = time.time()
            
            # Extract relevant information based on response format
            if response.get("response_code") == 1:  # Success
                result = {
                    "ioc": ioc,
                    "type": ioc_type,
                    "source": "VirusTotal",
                    "timestamp": datetime.now().isoformat(),
                    "response_code": response.get("response_code", 0),
                    "positives": response.get("positives", 0),
                    "total": response.get("total", 0),
                    "scan_date": response.get("scan_date", ""),
                    "permalink": response.get("permalink", ""),
                    "verbose_msg": response.get("verbose_msg", "")
                }
                
                # Add type-specific information
                if ioc_type == "domain":
                    result.update({
                        "categories": response.get("categories", {}),
                        "subdomains": response.get("subdomains", []),
                        "resolutions": response.get("resolutions", [])
                    })
                elif ioc_type == "ip":
                    result.update({
                        "country": response.get("country", ""),
                        "as_owner": response.get("as_owner", ""),
                        "resolutions": response.get("resolutions", [])
                    })
                elif ioc_type == "hash":
                    result.update({
                        "md5": response.get("md5", ""),
                        "sha1": response.get("sha1", ""),
                        "sha256": response.get("sha256", ""),
                        "scan_results": response.get("scans", {})
                    })
                elif ioc_type == "url":
                    result.update({
                        "scan_results": response.get("scans", {}),
                        "scan_id": response.get("scan_id", "")
                    })
            else:
                result = {
                    "ioc": ioc,
                    "type": ioc_type,
                    "source": "VirusTotal",
                    "timestamp": datetime.now().isoformat(),
                    "response_code": response.get("response_code", 0),
                    "verbose_msg": response.get("verbose_msg", "No results found"),
                    "error": "No results found in VirusTotal database"
                }
            
            return result
            
        except Exception as e:
            logger.error(f"VirusTotal API error for {ioc}: {e}")
            return {"error": str(e), "ioc": ioc, "type": ioc_type, "source": "VirusTotal"}
    
    def check_shodan(self, ioc: str, ioc_type: str) -> Dict:
        """Check IOC against Shodan API"""
        if not self.shodan_client:
            return {"error": "Shodan client not available"}
        
        # Rate limiting: 1 request per second
        current_time = time.time()
        if current_time - self.shodan_last_request < 1:
            time.sleep(1 - (current_time - self.shodan_last_request))
        
        try:
            if ioc_type == "ip":
                response = self.shodan_client.host(ioc)
                result = {
                    "ioc": ioc,
                    "type": ioc_type,
                    "source": "Shodan",
                    "timestamp": datetime.now().isoformat(),
                    "ports": response.get("ports", []),
                    "hostnames": response.get("hostnames", []),
                    "os": response.get("os", "Unknown"),
                    "org": response.get("org", "Unknown"),
                    "country": response.get("country_name", "Unknown"),
                    "city": response.get("city", "Unknown"),
                    "last_update": response.get("last_update", "Unknown"),
                    "tags": response.get("tags", []),
                    "vulns": response.get("vulns", [])
                }
            elif ioc_type == "domain":
                response = self.shodan_client.domain(ioc)
                result = {
                    "ioc": ioc,
                    "type": ioc_type,
                    "source": "Shodan",
                    "timestamp": datetime.now().isoformat(),
                    "subdomains": response.get("subdomains", []),
                    "tags": response.get("tags", []),
                    "data": response.get("data", [])
                }
            else:
                return {"error": f"Unsupported IOC type for Shodan: {ioc_type}"}
            
            self.shodan_last_request = time.time()
            return result
            
        except Exception as e:
            logger.error(f"Shodan API error for {ioc}: {e}")
            return {"error": str(e), "ioc": ioc, "type": ioc_type, "source": "Shodan"}
    
    def determine_ioc_type(self, ioc: str) -> str:
        """Determine the type of IOC based on its format"""
        ioc = ioc.strip()
        
        # IP address patterns
        if re.match(r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$', ioc):
            return "ip"
        
        # Domain patterns
        elif re.match(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$', ioc):
            return "domain"
        
        # URL patterns
        elif ioc.startswith(('http://', 'https://')):
            return "url"
        
        # Hash patterns (MD5, SHA1, SHA256)
        elif re.match(r'^[a-fA-F0-9]{32}$', ioc):
            return "hash"  # MD5
        elif re.match(r'^[a-fA-F0-9]{40}$', ioc):
            return "hash"  # SHA1
        elif re.match(r'^[a-fA-F0-9]{64}$', ioc):
            return "hash"  # SHA256
        
        else:
            return "unknown"
    
    def check_ioc(self, ioc: str) -> Dict:
        """Check a single IOC against all available APIs"""
        ioc_type = self.determine_ioc_type(ioc)
        
        if ioc_type == "unknown":
            return {"error": f"Could not determine IOC type for: {ioc}"}
        
        results = {
            "ioc": ioc,
            "type": ioc_type,
            "timestamp": datetime.now().isoformat(),
            "checks": {}
        }
        
        # Check VirusTotal
        if self.vt_client:
            vt_result = self.check_virustotal(ioc, ioc_type)
            results["checks"]["virustotal"] = vt_result
        
        # Check Shodan (only for IPs and domains)
        if self.shodan_client and ioc_type in ["ip", "domain"]:
            shodan_result = self.check_shodan(ioc, ioc_type)
            results["checks"]["shodan"] = shodan_result
        
        return results
    
    def process_ioc_file(self, file_path: str) -> List[Dict]:
        """Process a file containing multiple IOCs"""
        results = []
        
        try:
            with open(file_path, 'r') as f:
                iocs = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            
            self.console.print(f"[green]Processing {len(iocs)} IOCs from {file_path}[/green]")
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console
            ) as progress:
                task = progress.add_task("Checking IOCs...", total=len(iocs))
                
                for ioc in iocs:
                    progress.update(task, description=f"Checking: {ioc}")
                    result = self.check_ioc(ioc)
                    results.append(result)
                    progress.advance(task)
                    
                    # Small delay to be respectful to APIs
                    time.sleep(0.5)
            
            return results
            
        except FileNotFoundError:
            self.console.print(f"[red]File not found: {file_path}[/red]")
            return []
        except Exception as e:
            self.console.print(f"[red]Error processing file: {e}[/red]")
            return []
    
    def display_results(self, results: List[Dict]):
        """Display results in a formatted table"""
        if not results:
            self.console.print("[yellow]No results to display[/yellow]")
            return
        
        # Create summary table
        summary_table = Table(title="IOC Check Summary", show_header=True, header_style="bold magenta")
        summary_table.add_column("IOC", style="cyan")
        summary_table.add_column("Type", style="green")
        summary_table.add_column("VT Positives", style="red")
        summary_table.add_column("VT Total", style="yellow")
        summary_table.add_column("Shodan Results", style="blue")
        summary_table.add_column("Status", style="bold")
        
        for result in results:
            if "error" in result:
                summary_table.add_row(
                    result["ioc"],
                    result.get("type", "unknown"),
                    "N/A",
                    "N/A",
                    "N/A",
                    f"[red]Error: {result['error']}[/red]"
                )
                continue
            
            vt_check = result.get("checks", {}).get("virustotal", {})
            shodan_check = result.get("checks", {}).get("shodan", {})
            
            vt_malicious = vt_check.get("positives", 0) if "error" not in vt_check else "N/A"
            vt_total = vt_check.get("total", 0) if "error" not in vt_check else "N/A"
            shodan_results = "Available" if "error" not in shodan_check else "N/A"
            
            # Determine status
            if vt_malicious == "N/A":
                status = "[yellow]Unknown[/yellow]"
            elif vt_malicious > 0:
                status = "[red]Malicious[/red]"
            elif vt_total > 0 and vt_malicious == 0:
                status = "[yellow]Suspicious[/yellow]"
            else:
                status = "[green]Clean[/green]"
            
            summary_table.add_row(
                result["ioc"],
                result["type"],
                str(vt_malicious),
                str(vt_total),
                shodan_results,
                status
            )
        
        self.console.print(summary_table)
    
    def save_results(self, results: List[Dict], filename: str = None):
        """Save results to JSON file"""
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"ioc_results_{timestamp}.json"
        
        filepath = self.output_dir / filename
        
        try:
            with open(filepath, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            
            self.console.print(f"[green]Results saved to: {filepath}[/green]")
            
        except Exception as e:
            self.console.print(f"[red]Error saving results: {e}[/red]")

def main():
    """Main function"""
    parser = argparse.ArgumentParser(description="Security Automation - IOC Checker")
    parser.add_argument("--ioc", "-i", help="Single IOC to check")
    parser.add_argument("--file", "-f", help="File containing multiple IOCs (one per line)")
    parser.add_argument("--output", "-o", help="Output filename for results")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Initialize IOC checker
    checker = IOCChecker()
    
    if not args.ioc and not args.file:
        parser.error("Either --ioc or --file must be specified")
    
    results = []
    
    if args.ioc:
        # Check single IOC
        results = [checker.check_ioc(args.ioc)]
    
    elif args.file:
        # Check multiple IOCs from file
        results = checker.process_ioc_file(args.file)
    
    if results:
        # Display results
        checker.display_results(results)
        
        # Save results
        checker.save_results(results, args.output)
        
        # Print summary
        total_checked = len(results)
        errors = len([r for r in results if "error" in r])
        successful = total_checked - errors
        
        checker.console.print(f"\n[bold]Summary:[/bold]")
        checker.console.print(f"Total IOCs checked: {total_checked}")
        checker.console.print(f"Successful checks: {successful}")
        checker.console.print(f"Errors: {errors}")

if __name__ == "__main__":
    import re
    main()
