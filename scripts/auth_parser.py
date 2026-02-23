#!/usr/bin/env python3
"""
Auth Log Parser - Security Dashboard Component 1
Parses /var/log/auth.log for failed login attempts
Author: Solace Ngugi
Date: 21-02-2025
"""

import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box

# Detect if we're being run by the dashboard (not in a real terminal)
IN_DASHBOARD = not sys.stdout.isatty()

# Configure console based on environment
if IN_DASHBOARD:
    # Force console to output ANSI codes even in subprocess
    console = Console(force_terminal=True, color_system="truecolor")
else:
    console = Console()

# ── Configuration ──────────────────────────────────────────────
LOG_FILE = "/var/log/auth.log"
ALERT_THRESHOLD = 5          # How many failures before we flag an IP
MAX_LINES = 5000             # How many log lines to read (keeps it fast)
# ───────────────────────────────────────────────────────────────

console = Console()

def read_log(filepath, max_lines):
    """
    Reads the auth log file.
    Uses 'sudo tail' because auth.log requires root to read.
    Returns a list of log lines.
    """
    try:
        result = subprocess.run(
            ["sudo", "tail", f"-{max_lines}", filepath],
            capture_output=True,
            text=True
        )
        return result.stdout.splitlines()
    except Exception as e:
        console.print(f"[red]Error reading log: {e}[/red]")
        return []


def parse_failed_logins(lines):
    """
    Searches each line for failed login patterns.
    Returns a dict: { ip_address: [list of (timestamp, username)] }
    
    The regex pattern explained:
    - 'Failed password for' matches the exact phrase SSH writes
    - '(\\S+)' captures the username (any non-space characters)
    - 'from (\\d+\\.\\d+\\.\\d+\\.\\d+)' captures the IP address
    Updated to handle both old syslog and new ISO timestamp formats
    """

    failed_lines = [l for l in lines if "Failed password" in l]
    if failed_lines:
        console.print(f"[yellow]DEBUG: Found {len(failed_lines)} failed login lines[/yellow]")
    
    # Updated pattern to handle ISO timestamps with timezone AND old syslog format
    pattern = re.compile(
        r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[\.,]\d+[\+\-]\d{2}:\d{2}|\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
    )
    
    # defaultdict means we don't need to check if a key exists before appending
    failed_attempts = defaultdict(list)
    
    for line in lines:
        match = pattern.search(line)
        if match:
            timestamp = match.group(1)
            username  = match.group(2)
            ip        = match.group(3)
            failed_attempts[ip].append((timestamp, username))
    
    return failed_attempts


def classify_threat(count):
    """
    Assigns a threat level based on attempt count.
    This mirrors how real SIEMs like Splunk classify events.
    """
    if count >= 50:
        return "[red bold]CRITICAL[/red bold]", "🔴"
    elif count >= 20:
        return "[red]HIGH[/red]", "🟠"
    elif count >= ALERT_THRESHOLD:
        return "[yellow]MEDIUM[/yellow]", "🟡"
    else:
        return "[green]LOW[/green]", "🟢"


def format_timestamp(timestamp):
    """Format timestamp to be more readable"""
    if 'T' in timestamp:
        # ISO format: extract time only
        try:
            time_part = timestamp.split('T')[1].split('.')[0]
            return time_part
        except:
            return timestamp
    else:
        # Old syslog format: return as is
        return timestamp


def display_dashboard(failed_attempts):
    """
    Uses the 'rich' library to display a formatted security dashboard.
    """
    
    # Header Panel
    title = Text("🛡️  SECURITY DASHBOARD — AUTH LOG ANALYSIS", style="bold white on dark_blue")
    console.print(Panel(title, border_style="blue"))
    console.print(f"[dim]Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]")
    console.print(f"[dim]Log File: {LOG_FILE} | Lines Analysed: {MAX_LINES}[/dim]\n")
    
    # Summary Stats
    total_ips      = len(failed_attempts)
    total_attempts = sum(len(v) for v in failed_attempts.values())
    flagged_ips    = sum(1 for v in failed_attempts.values() if len(v) >= ALERT_THRESHOLD)
    
    console.print(Panel(
        f"[cyan]Total Unique IPs:[/cyan] {total_ips}   "
        f"[yellow]Total Failed Attempts:[/yellow] {total_attempts}   "
        f"[red]Flagged IPs (≥{ALERT_THRESHOLD} attempts):[/red] {flagged_ips}",
        title="Summary",
        border_style="cyan"
    ))
    
    if not failed_attempts:
        console.print("\n[green]😄 No failed login attempts found in recent logs.[/green]")
        return
    
    # Build the main table
    table = Table(
        title="Failed Login Attempts by IP Address",
        box=box.ROUNDED,
        border_style="blue",
        header_style="bold cyan",
        show_lines=True
    )
    
    table.add_column("Threat", justify="center", width=12)
    table.add_column("IP Address",  style="white",  width=18)
    table.add_column("Attempts",    justify="right", width=10)
    table.add_column("Usernames Tried",              width=30)
    table.add_column("Last Seen",                    width=12)
    
    # Sort IPs by attempt count, highest first (most dangerous at top)
    sorted_ips = sorted(failed_attempts.items(), key=lambda x: len(x[1]), reverse=True)
    
    for ip, attempts in sorted_ips:
        count = len(attempts)
        threat_label, icon = classify_threat(count)
        
        # Get unique usernames tried from this IP
        usernames = list(set(a[1] for a in attempts))
        usernames_str = ", ".join(usernames[:5])  # Show max 5
        if len(usernames) > 5:
            usernames_str += f" (+{len(usernames)-5} more)"
        
        last_seen = format_timestamp(attempts[-1][0]) if attempts else "Unknown"
        
        table.add_row(
            f"{icon} {threat_label}",
            ip,
            str(count),
            usernames_str,
            last_seen
        )
    
    console.print(table)
    
    # Recommendations panel based on threat level
    if flagged_ips > 0:
        # Check if any CRITICAL or HIGH threats exist
        critical_ips = [ip for ip, attempts in failed_attempts.items() if len(attempts) >= 50]
        high_ips = [ip for ip, attempts in failed_attempts.items() if 20 <= len(attempts) < 50]
        
        if critical_ips:
            console.print(Panel(
                "[red bold]🚨 CRITICAL THREAT DETECTED! 🚨[/red bold]\n"
                f"[red]Immediate action required for IPs: {', '.join(critical_ips)}[/red]\n"
                "• Block these IPs immediately: [cyan]sudo ufw deny from <IP>[/cyan]\n"
                "• Check for ongoing brute force attack\n"
                "• Consider changing all passwords\n"
                "• Review sshd config: [cyan]sudo nano /etc/ssh/sshd_config[/cyan]",
                border_style="red",
                title="🚨 EMERGENCY ACTION REQUIRED"
            ))
        elif high_ips:
            console.print(Panel(
                "[red]⚠️  HIGH THREAT LEVEL DETECTED[/red]\n"
                f"[red]Suspicious IPs: {', '.join(high_ips)}[/red]\n"
                "• Block these IPs: [cyan]sudo ufw deny from <IP>[/cyan]\n"
                "• Consider installing [cyan]fail2ban[/cyan]\n"
                "• Monitor logs continuously",
                border_style="red",
                title="HIGH ALERT"
            ))
        else:
            console.print(Panel(
                "[yellow]⚠️  RECOMMENDATIONS:[/yellow]\n"
                "• Block flagged IPs using: [cyan]sudo ufw deny from <IP>[/cyan]\n"
                "• Consider installing [cyan]fail2ban[/cyan] for automatic blocking\n"
                "• Review if SSH is exposed publicly — restrict to known IPs if possible",
                border_style="yellow",
                title="Action Required"
            ))


def main():
    console.print("[cyan]Reading auth log...[/cyan]")
    lines           = read_log(LOG_FILE, MAX_LINES)
    failed_attempts = parse_failed_logins(lines)
    display_dashboard(failed_attempts)


if __name__ == "__main__":
    main()