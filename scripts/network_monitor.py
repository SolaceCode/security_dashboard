#!/usr/bin/env python3
"""
Network Connection Monitor - Security Dashboard Component 2
Shows active connections and flags suspicious outbound traffic.
Author: Solace Ngugi
Date: 22-02-2026
"""

import psutil
import socket
import sys
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

# ── Configuration ──────────────────────────────────────────────
# Detect if we're being run by the dashboard (not in a real terminal)
IN_DASHBOARD = not sys.stdout.isatty()

# Configure console based on environment
if IN_DASHBOARD:
    # Force console to output ANSI codes even in subprocess
    console = Console(force_terminal=True, color_system="truecolor")
else:
    console = Console()

# Suspicious port list - ports commonly used by malware or backdoors
SUSPICIOUS_PORTS = {
    4444: "Metasploit default",      
    1337: "Common backdoor port",
    31337: "Elite/backdoor",
    9001:  "Tor relay",
    9050:  "Tor proxy",
    6667:  "IRC (botnet C2)",
    6666:  "IRC (botnet C2)",
    5555:  "Android ADB/open backdoor",
    8080:  "Proxy/tunneling",
    8443:  "Alternative SSL/proxy",
    23:    "Telnet (insecure)",
    21:    "FTP (insecure)",
    1433:  "SQL Server (targeted)",
    3306:  "MySQL (targeted)",
    5900:  "VNC (remote desktop)",
    5800:  "VNC HTTP",
    6660:  "IRC often used by bots",
    6668:  "IRC often used by bots",
    6669:  "IRC often used by bots",
    7000:  "Azureus/Vuze (P2P)",
    6881:  "BitTorrent",
    6889:  "BitTorrent",
    6346:  "Gnutella (P2P)",
    6699:  "Napster (P2P)",
    11211: "Memcached (DDoS vector)",
    27017: "MongoDB (targeted)",
    6379:  "Redis (targeted)",
    9200:  "Elasticsearch (targeted)",
}

# Ports that are normal and expected (safe/common services)
KNOWN_SAFE_PORTS = {
    80,    # HTTP
    443,   # HTTPS
    53,    # DNS
    22,    # SSH
    25,    # SMTP
    587,   # SMTP submission
    993,   # IMAPS
    995,   # POP3S
    143,   # IMAP
    110,   # POP3
    67,    # DHCP server
    68,    # DHCP client
    123,   # NTP
    161,   # SNMP
    162,   # SNMP trap
    389,   # LDAP
    636,   # LDAPS
    445,   # SMB (though often attacked, it's legitimate Windows sharing)
    139,   # NetBIOS
    631,   # CUPS printing
}
# 
def format_timestamp():
    """Returns formatted current timestamp."""
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')


def get_connections():
    """
    Uses psutil to get all active network connections.
    psutil is cross-platform — the same code works on Linux, Mac, Windows.
    Enterprise tools use similar approaches at massive scale.
    """
    connections = []
    
    try:
        for conn in psutil.net_connections(kind='inet'):
            # Only care about connections that are actually connected
            if conn.status != 'ESTABLISHED':
                continue
            
            # Skip connections with no remote address
            if not conn.raddr:
                continue
            
            # Get the process name that owns this connection
            try:
                process = psutil.Process(conn.pid)
                proc_name = process.name()
                proc_cmdline = " ".join(process.cmdline()[:3])  # First 3 args
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = "unknown"
                proc_cmdline = ""
            except TypeError:
                proc_name = "unknown"
                proc_cmdline = ""
            
            local_ip, local_port = conn.laddr
            remote_ip, remote_port = conn.raddr
            
            # Try to resolve remote hostname (reverse DNS lookup)
            try:
                remote_host = socket.gethostbyaddr(remote_ip)[0]
            except (socket.herror, socket.gaierror):
                remote_host = remote_ip  # Use IP if no hostname found
            
            connections.append({
                "pid": conn.pid,
                "process": proc_name,
                "cmdline": proc_cmdline,
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_host": remote_host,
                "remote_port": remote_port,
            })
    
    except psutil.AccessDenied:
        console.print("[yellow]Note: Run with sudo for complete connection data[/yellow]")
    except Exception as e:
        console.print(f"[red]Error getting connections: {e}[/red]")
    
    return connections


def flag_connection(conn):
    """
    Applies rules to decide if a connection looks suspicious.
    Returns (is_suspicious, reason, severity)
    
    This is the core of an IDS (Intrusion Detection System).
    Real IDS tools like Snort use thousands of these rules.
    """
    port = conn["remote_port"]
    process = conn["process"].lower()
    cmdline = conn["cmdline"].lower()
    
    # CRITICAL flags - immediate attention
    if port in SUSPICIOUS_PORTS:
        return True, "CRITICAL", f"🚨 Known malicious port: {SUSPICIOUS_PORTS[port]}"
    
    # Check for network scanning/tool processes
    suspicious_processes = ["nc", "ncat", "netcat", "nmap", "hydra", "medusa", "john", "aircrack", "metasploit", "msfconsole"]
    for sp in suspicious_processes:
        if sp in process or sp in cmdline:
            return True, "HIGH", f"⚠️  Network attack tool: {sp}"
    
    # Check for connections to known bad ports (not immediately malicious but worth noting)
    if port in [22, 23, 21, 3389, 5900]:  # SSH, Telnet, FTP, RDP, VNC
        return False, "MEDIUM", f"ℹ️  Remote administration port ({port})"
    
    # High port connections (can be legit, but worth noting)
    if port > 32768 and port not in KNOWN_SAFE_PORTS:
        return False, "LOW", f"ℹ️  Ephemeral port ({port})"
    
    # Check for Tor/proxy traffic
    if port in [9050, 9051, 9150]:
        return True, "HIGH", "🚨 Tor/anonymizer detected"
    
    # Check for P2P/file sharing
    p2p_ports = [6881, 6889, 6346, 6699, 1337, 4662, 4672, 6699]
    if port in p2p_ports:
        return True, "MEDIUM", "⚠️  P2P/file sharing port"
    
    return False, "INFO", ""


def display_network_dashboard(connections):
    """Displays the network monitoring dashboard."""
    
    title_text = "🌐  NETWORK CONNECTION MONITOR"
    console.print(Panel(title_text, border_style="green", style="bold white"))
    console.print(f"[dim]Scan Time: {format_timestamp()}[/dim]\n")
    
    if not connections:
        console.print("[green]No established connections found.[/green]")
        console.print(Panel(
            "[green]✅ No active network connections detected.[/green]",
            border_style="green"
        ))
        return
    
    suspicious_count = 0
    critical_count = 0
    high_count = 0
    
    table = Table(
        title=f"Active Network Connections ({len(connections)} total)",
        box=box.ROUNDED,
        border_style="green",
        header_style="bold green",
        show_lines=True
    )
    
    table.add_column("Status", width=8, justify="center")
    table.add_column("Process", width=16)
    table.add_column("PID", width=7, justify="right")
    table.add_column("Remote Host", width=30)
    table.add_column("Remote IP", width=15)
    table.add_column("Port", width=6, justify="right")
    table.add_column("Alert", width=30)
    
    # Sort: critical first, then high, then medium, then info
    def sort_key(c):
        is_suspicious, severity, _ = flag_connection(c)
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        return (severity_order.get(severity, 99), c["process"])
    
    for conn in sorted(connections, key=sort_key):
        is_suspicious, severity, reason = flag_connection(conn)
        
        if severity == "CRITICAL":
            critical_count += 1
            suspicious_count += 1
            status = "🔴 CRITICAL"
            row_style = "red bold"
            icon = "🚨"
        elif severity == "HIGH":
            high_count += 1
            suspicious_count += 1
            status = "🟠 HIGH"
            row_style = "red"
            icon = "⚠️"
        elif severity == "MEDIUM":
            suspicious_count += 1
            status = "🟡 MEDIUM"
            row_style = "yellow"
            icon = "⚡"
        elif severity == "LOW":
            status = "🔵 LOW"
            row_style = "cyan"
            icon = "ℹ️"
        else:
            status = "🟢 OK"
            row_style = "white"
            icon = ""
        
        display_reason = f"{icon} {reason}" if reason else ""
        
        table.add_row(
            status,
            conn["process"][:15],
            str(conn["pid"]) if conn["pid"] else "-",
            conn["remote_host"][:29],
            conn["remote_ip"],
            str(conn["remote_port"]),
            display_reason[:29],
            style=row_style
        )
    
    console.print(table)
    
    # Summary statistics
    console.print()
    summary = (
        f"[cyan]Total Connections: {len(connections)}[/cyan]   "
        f"[red bold]Critical: {critical_count}[/red bold]   "
        f"[red]High: {high_count}[/red]   "
        f"[yellow]Suspicious Total: {suspicious_count}[/yellow]"
    )
    console.print(Panel(summary, border_style="blue"))
    
    # Alert panels based on threat level
    if critical_count > 0:
        console.print(Panel(
            "[red bold]🚨 CRITICAL THREAT DETECTED - IMMEDIATE ACTION REQUIRED[/red bold]\n\n"
            f"[red]• {critical_count} critical connection(s) found[/red]\n"
            "• These connections indicate possible active compromise\n"
            "• Commands to investigate:\n"
            "  [cyan]sudo ss -tunap | grep ESTAB[/cyan]\n"
            "  [cyan]sudo lsof -i -n | grep ESTABLISHED[/cyan]\n"
            "  [cyan]ps aux | grep -E 'nc|nmap|hydra'[/cyan]\n"
            "• Kill suspicious processes: [cyan]sudo kill -9 <PID>[/cyan]\n"
            "• Block suspicious IPs: [cyan]sudo ufw deny from <IP>[/cyan]",
            border_style="red",
            title="🚨 EMERGENCY RESPONSE REQUIRED"
        ))
    elif high_count > 0:
        console.print(Panel(
            "[red]⚠️  HIGH THREAT CONNECTIONS DETECTED[/red]\n\n"
            f"[red]• {high_count} high-risk connection(s) found[/red]\n"
            "• Investigate these connections immediately\n"
            "• Check for unauthorized remote access tools\n"
            "• Review running processes: [cyan]ps aux | grep -v grep[/cyan]",
            border_style="red",
            title="HIGH ALERT"
        ))
    elif suspicious_count > 0:
        console.print(Panel(
            "[yellow]🔍 Suspicious Connections Found[/yellow]\n\n"
            f"[yellow]• {suspicious_count} connection(s) flagged for review[/yellow]\n"
            "• Monitor these connections for unusual behavior\n"
            "• Check if you recognize the remote hosts\n"
            "• Review your firewall rules if unexpected",
            border_style="yellow",
            title="Investigation Recommended"
        ))
    else:
        console.print(Panel(
            "[green]✅ All connections appear normal[/green]\n"
            "• No suspicious network activity detected\n"
            "• Good security posture maintained",
            border_style="green"
        ))


def main():
    """Main function to run the network monitor."""
    console.print("[green]Scanning network connections...[/green]")
    connections = get_connections()
    display_network_dashboard(connections)


if __name__ == "__main__":
    main()