#!/usr/bin/env python3
"""
Security Analysis Master Dashboard
Combines auth log analysis and network monitoring into one live view.
Refreshes every 30 seconds automatically.
"""

import time
import subprocess
import sys
import os
import pwd
import re
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich import print as rprint

console = Console()
REFRESH_SECONDS = 30


def strip_ansi_codes(text):
    """Remove ANSI color codes if they're causing issues."""
    ansi_pattern = re.compile(r'\x1b\[[0-9;]*[mK]')
    return ansi_pattern.sub('', text)


def run_script(script_path):
    """Runs a script and returns output with ANSI color codes preserved."""
    try:
        # Force terminal mode with environment variables
        env = os.environ.copy()
        env['FORCE_COLOR'] = '1'
        env['CLICOLOR_FORCE'] = '1'
        env['PYTHONUNBUFFERED'] = '1'
        env['TERM'] = 'xterm-256color'  # Add TERM for better color support
        
        # Use pseudo-terminal to trick Rich into thinking it's a real terminal
        result = subprocess.run(
            ["sudo", "python3", script_path],
            capture_output=True,
            text=True,
            env=env
        )
        
        # If we got output, return it
        if result.stdout.strip():
            return result.stdout
        # If no stdout but there's stderr, that might be the issue
        elif result.stderr.strip():
            return f"[yellow]Script error: {result.stderr}[/yellow]"
        else:
            return None
            
    except Exception as e:
        return f"[red]Error running script: {e}[/red]"


def get_user_home():
    """Get the home directory of the user who invoked sudo."""
    try:
        # Get the original user (the one who ran sudo)
        sudo_user = os.environ.get('SUDO_USER')
        if sudo_user:
            return pwd.getpwnam(sudo_user).pw_dir
    except:
        pass
    # Fallback to current user's home
    return os.path.expanduser("~")


def build_header():
    """Builds the dashboard header."""
    now = datetime.now().strftime("%A, %d %B %Y  |  %H:%M:%S")
    return Panel(
        Text(f"🛡️  SECURITY ANALYSIS DASHBOARD  |  {now}", 
             style="bold white", justify="center"),
        style="on dark_blue",
        border_style="bright_blue"
    )


def build_system_stats():
    """Quick system stats panel."""
    import psutil
    cpu    = psutil.cpu_percent(interval=1)
    mem    = psutil.virtual_memory()
    disk   = psutil.disk_usage('/')
    
    cpu_color  = "red" if cpu > 80  else "yellow" if cpu > 50  else "green"
    mem_color  = "red" if mem.percent > 85 else "yellow" if mem.percent > 60 else "green"
    disk_color = "red" if disk.percent > 90 else "yellow" if disk.percent > 75 else "green"
    
    stats = (
        f"[{cpu_color}]CPU: {cpu:.1f}%[/{cpu_color}]   "
        f"[{mem_color}]RAM: {mem.percent:.1f}% ({mem.used // 1024**2}MB / {mem.total // 1024**2}MB)[/{mem_color}]   "
        f"[{disk_color}]Disk: {disk.percent:.1f}%[/{disk_color}]"
    )
    
    return Panel(stats, title="System Resources", border_style="blue")


def main():
    # Get the actual user's home directory otherwise you would have to update file path once you clone the project (dynamic routing basically)
    user_home = get_user_home()
    script_base = os.path.join(user_home, "security-dashboard", "scripts")
    
    console.clear()
    console.print(build_header())
    console.print("\n[cyan]Initialising Security Dashboard...[/cyan]")
    console.print(f"[dim]Auto-refreshes every {REFRESH_SECONDS} seconds. Press Ctrl+C to exit.[/dim]\n")
    console.print(f"[dim]Script directory: {script_base}[/dim]\n")
    
    scripts = {
        "AUTH LOG ANALYSIS": os.path.join(script_base, "auth_parser.py"),
        "NETWORK MONITOR":   os.path.join(script_base, "network_monitor.py"),
    }
    
    try:
        while True:
            console.clear()
            console.print(build_header())
            console.print(build_system_stats())
            console.print()
            
            any_output = False
            
            for section_title, script_path in scripts.items():
                console.print(Panel(
                    f"[cyan]▶ Running: {section_title}[/cyan]",
                    border_style="cyan"
                ))
                
                # Check if script exists
                if not os.path.exists(script_path):
                    console.print(f"[red]❌ Script not found: {script_path}[/red]")
                    console.print()
                    continue
                
                output = run_script(script_path)
                if output:
                    # Rich will interpret the ANSI codes
                    console.print(output, highlight=False, soft_wrap=True)
                    any_output = True
                else:
                    console.print("[yellow]⚠️  No output from script - check if it's generating data[/yellow]")
                console.print()
            
            if not any_output:
                console.print(Panel(
                    "[yellow]No data from any monitoring scripts. Check:\n"
                    f"• Scripts exist in: {script_base}\n"
                    "• Are the scripts executable? (sudo chmod +x *.py)\n"
                    "• Do they work when run directly? (sudo python3 auth_parser.py)\n"
                    "• Is SSH running? (sudo systemctl status ssh)[/yellow]",
                    border_style="yellow"
                ))
            
            console.print(Panel(
                f"[dim]Next refresh in {REFRESH_SECONDS} seconds... | Press Ctrl+C to exit[/dim]",
                border_style="dim"
            ))
            
            time.sleep(REFRESH_SECONDS)
    
    except KeyboardInterrupt:
        console.print("\n[yellow]Dashboard stopped by user.[/yellow]")


if __name__ == "__main__":
    main()