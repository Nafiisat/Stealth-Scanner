import nmap
import requests
from rich.console import Console

console = Console()
nm = nmap.PortScanner()

# NVD CVE API endpoint
CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch="

def scan_target(target):
    console.print(f"[bold green]Scanning {target}...[/bold green]")
    nm.scan(target, arguments='-sV')  # -sV = service/version detection
    
    for host in nm.all_hosts():
        console.print(f"\n[bold cyan]Host: {host}[/bold cyan]")
        for proto in nm[host].all_protocols():
            ports = nm[host][proto].keys()
            for port in sorted(ports):
                service = nm[host][proto][port]['name']
                version = nm[host][proto][port]['version']
                console.print(f"[yellow]Port {port}[/yellow]: {service} {version}")
                
                if version:
                    check_cves(service, version)

def check_cves(service, version):
    query = f"{service} {version}"
    response = requests.get(CVE_API + query)
    if response.status_code == 200:
        data = response.json()
        total_cves = data.get("totalResults", 0)
        if total_cves > 0:
            console.print(f"[red]⚠ Found {total_cves} CVEs for {service} {version}[/red]")
        else:
            console.print(f"[green]No known CVEs for {service} {version}[/green]")

if __name__ == "__main__":
    target_ip = input("Enter target IP: ")
    scan_target(target_ip)