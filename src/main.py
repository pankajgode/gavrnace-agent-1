"""
Main entry point for Guardian Agent
CLI commands: discover, scan, monitor, inspect, map, risk, alerts, live, dashboard, help

Shadow AI focus:
  - map / inspect  → sub-agents under each main agent
  - track actions  → what they do + targets
  - permissions    → check grants vs observed
  - risk           → score 0–100
  - alerts         → notify on unauthorized actions
  - dashboard      → launch web UI on port 5003
"""

import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
import argparse
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import json
import signal
from dotenv import load_dotenv
load_dotenv()

# Enforce canonical DB path from settings / env
_DB_PATH = os.getenv(
    "GUARDIAN_DB",
    str(Path.home() / ".guardian_agent" / "guardian.db"),
)

from rich.console import Console

from src.discovery import DiscoveryEngine
from src.core.database import Database
from src.ui import GuardianUI
from src.agent_inspector import AgentInspector

console = Console()


def load_config_file(config_path: str) -> None:
    """Load configuration JSON and populate environment variables."""
    p = Path(config_path)
    if not p.is_file():
        console.print(f"[red]Config file not found: {config_path}[/red]")
        return
    try:
        with open(p, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if "database" in cfg and "path" in cfg["database"]:
            os.environ.setdefault("GUARDIAN_DB", str(Path(os.path.expanduser(cfg["database"]["path"])).resolve()))
        if "rag" in cfg and "api_url" in cfg["rag"]:
            os.environ.setdefault("RAG_API_URL", cfg["rag"]["api_url"])
        if "siem" in cfg:
            s = cfg["siem"]
            if "enabled" in s:
                os.environ.setdefault("SIEM_ENABLED", str(s["enabled"]).lower())
            if "url" in s and s["url"]:
                os.environ.setdefault("SIEM_URL", s["url"])
            if "token" in s and s["token"]:
                os.environ.setdefault("SIEM_TOKEN", s["token"])
            if "min_severity" in s:
                os.environ.setdefault("SIEM_MIN_SEV", s["min_severity"])
        if "llm" in cfg:
            l = cfg["llm"]
            if "model" in l:
                os.environ.setdefault("OPENAI_MODEL", l["model"])
        console.print(f"[green]Loaded configuration from {config_path}[/green]")
    except Exception as exc:
        console.print(f"[yellow]Warning: Could not parse config file {config_path}: {exc}[/yellow]")


def shutdown_gracefully(signum=None, frame=None):
    """Graceful shutdown hook for SIEM flush, WS close, and clean exit."""
    try:
        from src.reports.siem import _default_exporter
        if _default_exporter is not None and _default_exporter.enabled:
            _default_exporter.stop()
    except Exception:
        pass
    try:
        from src.analysis.event_processor import _default_processor
        if _default_processor is not None:
            _default_processor.stop()
    except Exception:
        pass
    if signum is not None:
        sys.exit(0)


signal.signal(signal.SIGINT, shutdown_gracefully)
signal.signal(signal.SIGTERM, shutdown_gracefully)


class GuardianCLI:
    def __init__(self):
        self.discovery = DiscoveryEngine()
        self.db = Database(_DB_PATH)
        self.ui = GuardianUI()
        self.inspector = AgentInspector(self.db)
        # Seed only if the legacy method exists (compat with both DB layers)
        if hasattr(self.db, "seed_unauthorized_permissions"):
            try:
                self.db.seed_unauthorized_permissions()
            except Exception:
                pass

    def command_discover(self):
        """Discover running AI models (friend's discovery module)."""
        self.ui.show_discover_animation()
        models = self.discovery.discover_running_models()
        self.ui.display_models(models)

        if models:
            print()
            console.print(
                "[dim]Map sub-agents + run Shadow AI inspect? (y/n)[/dim]"
            )
            choice = input("> ").lower().strip()
            if choice == 'y':
                self.command_inspect()

    def command_scan(self, model_name: str = None):
        """Scan permissions for a model (legacy + Shadow AI check)."""
        models = self.db.get_all_models()

        if not models:
            console.print("[red]No models found. Run 'guardian discover' first.[/red]")
            return

        if model_name:
            target = next(
                (m for m in models if m['model_name'].lower() == model_name.lower()),
                None,
            )
            if not target:
                console.print(f"[red]Model '{model_name}' not found[/red]")
                return
            permissions = self.db.get_permissions_for_model(target['id'])
            self.ui.display_model_permissions(target['model_name'], permissions)
            report = self.inspector.check_permissions(parent_model_id=target['id'])
            console.print(
                f"\n[cyan]Shadow AI unauthorized actions: "
                f"{report.get('total_unauthorized', 0)}[/cyan]"
            )
        else:
            for model in models:
                permissions = self.db.get_permissions_for_model(model['id'])
                self.ui.display_model_permissions(model['model_name'], permissions)
                print("\n" + "=" * 60 + "\n")

    def command_live(self, watch: bool = False):
        """Real-time agents on Desktop + Browser (no stale history)."""
        if watch:
            from src.realtime_monitor import run_realtime_loop
            run_realtime_loop(interval=2.0)
            return

        from src.realtime_monitor import RealtimeScanner, render_realtime_panel
        from rich.console import Console

        console.print(
            "[bold green]Realtime snapshot (Desktop + Browser, live only)...[/bold green]"
        )
        scanner = RealtimeScanner(self.db)
        snap = scanner.snapshot()
        by_name = {
            a['model_name'].lower(): a
            for a in (snap.get('desktop') or []) + (snap.get('browser') or [])
        }
        for tree in snap.get('trees') or []:
            p = tree.get('parent') or {}
            raw = by_name.get((p.get('model_name') or '').lower(), {})
            for k in ('window_title', 'url', 'channel', 'source'):
                if raw.get(k):
                    p[k] = raw[k]
        Console(force_terminal=True).print(render_realtime_panel(snap))
        console.print(
            "[dim]For continuous realtime: python run_realtime.py[/dim]"
        )

    def command_map(self, model_name: str = None):
        """Map sub-agents under each main agent."""
        if model_name:
            result = self.inspector.map_sub_agents(parent_name=model_name)
            if result.get('mode') == 'single':
                tree = {
                    'parent': result['parent'],
                    'sub_agents': result['sub_agents'],
                }
                self.ui.display_subagent_map([tree])
            else:
                console.print("[red]Parent agent not found[/red]")
        else:
            # Ensure mapping exists for all discovered parents
            self.inspector.map_sub_agents()
            trees = self.inspector.get_map()
            self.ui.display_subagent_map(trees)

    def command_inspect(self, model_name: str = None, demo: bool = True):
        """Full Shadow AI pipeline for one or all main agents."""
        console.print("[bold green]Running Shadow AI inspect...[/bold green]")
        try:
            report = self.inspector.inspect(
                parent_name=model_name,
                run_demo_actions=demo,
            )
        except Exception as exc:
            console.print(f"[red]Inspect failed: {exc}[/red]")
            console.print("[dim]Tip: make sure at least one AI agent has been discovered first.[/dim]")
            return

        trees = self.inspector.get_map(
            parent_model_id=(report.get('map') or {})
            .get('parent', {})
            .get('id')
        ) if model_name else self.inspector.get_map()

        # If single-mode map, normalize trees
        mapped = report.get('map') or {}
        if mapped.get('mode') == 'single':
            trees = [{
                'parent': mapped['parent'],
                'sub_agents': mapped.get('sub_agents') or [],
            }]
        elif not trees:
            trees = self.inspector.get_map()

        self.ui.display_subagent_map(trees)

        activity = report.get('activity') or {}
        if activity.get('results'):
            self.ui.display_actions(
                activity['results'],
                title=(
                    f"Tracked Actions "
                    f"({activity.get('unauthorized', 0)} unauthorized / "
                    f"{activity.get('tracked', 0)} total)"
                ),
            )

        risk = report.get('risk') or {}
        self.ui.display_risk(risk)
        self.ui.display_alerts(report.get('alerts') or [])

    def command_risk(self, model_name: str = None):
        """Calculate and show risk scores."""
        risk = self.inspector.calculate_risk(parent_name=model_name)
        self.ui.display_risk(risk)

    def command_alerts(self, all_alerts: bool = False):
        """Show unauthorized-action alerts."""
        alerts = self.inspector.get_alerts(pending_only=not all_alerts)
        self.ui.display_alerts(alerts)

    def command_monitor(self):
        """Start continuous monitoring with Shadow AI checks."""
        console.print("[bold green]Guardian Agent Monitoring Started[/bold green]")
        console.print("[dim]Press Ctrl+C to stop[/dim]")

        try:
            import time

            while True:
                models = self.discovery.discover_running_models()

                for model in models:
                    # Ensure sub-agent map exists
                    self.inspector.map_sub_agents(parent_model_id=model['id'])

                    # Track a lightweight heartbeat scan via legacy path
                    permissions = self.discovery.scan_permissions_for_model(
                        model['id'],
                        model,
                    )
                    unauthorized = [
                        p for p in permissions if not p.get('is_authorized', False)
                    ]
                    if unauthorized:
                        model_perms = self.db.get_permissions_for_model(model['id'])
                        risky = [
                            p for p in model_perms if not p.get('is_authorized', False)
                        ]
                        if risky:
                            console.print(
                                f"[red]ALERT: {model['model_name']} has "
                                f"unauthorized permissions![/red]"
                            )
                            console.print(
                                f"[dim]Actions: "
                                f"{', '.join(p['action'] for p in risky)}[/dim]"
                            )

                    risk = self.inspector.calculate_risk(parent_model_id=model['id'])
                    if risk.get('level') in ('high', 'critical'):
                        console.print(
                            f"[red]RISK {risk['level'].upper()}: "
                            f"{model['model_name']} score={risk['score']}[/red]"
                        )

                pending = self.inspector.get_alerts(pending_only=True)
                if pending:
                    self.ui.display_alerts(pending[:5])

                time.sleep(10)

        except KeyboardInterrupt:
            console.print("\n[yellow]Monitoring stopped[/yellow]")

    def command_dashboard(self, port: int = 5003, no_relay: bool = False):
        """Launch the web dashboard on port 5003."""
        console.print(
            f"[bold green]Starting Guardian Dashboard on http://localhost:{port}[/bold green]"
        )
        console.print("[dim]Pages: / /agents /subagents /alerts /risk /reports /settings[/dim]")
        console.print("[dim]Press Ctrl+C to stop[/dim]")
        try:
            from src.web.dashboard import run_dashboard
            run_dashboard(port=port, relay=not no_relay)
        except ImportError as exc:
            console.print(f"[red]Dashboard unavailable: {exc}[/red]")
            console.print(
                "[dim]Install: pip install flask flask-socketio flask-cors python-socketio[client][/dim]"
            )

    def run(self):
        parser = argparse.ArgumentParser(
            description="Guardian Agent - Shadow AI Security Monitor",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  guardian live                  Which agents work NOW + their sub-agents
  guardian discover              Find running AI models (discovery)
  guardian map                   Map sub-agents under each main agent
  guardian map --model DemoCrewAI
  guardian inspect               Map + track + perms + risk + alerts
  guardian inspect --model gpt-4
  guardian risk                  Calculate risk scores
  guardian alerts                Show unauthorized-action alerts
  guardian scan                  Scan permissions
  guardian monitor               Continuous monitoring
            """,
        )

        parser.add_argument(
            'command',
            nargs='?',
            default='inspect',
            choices=[
                'discover', 'scan', 'monitor', 'help',
                'inspect', 'map', 'risk', 'alerts', 'live', 'dashboard',
            ],
            help='Command to execute (default: inspect)',
        )
        parser.add_argument('--config', type=str, help='Path to configuration JSON file')
        parser.add_argument('--model', type=str, help='Main agent / model name')
        parser.add_argument(
            '--all-alerts',
            action='store_true',
            help='Show acknowledged alerts too',
        )
        parser.add_argument(
            '--no-demo',
            action='store_true',
            help='Skip demo action simulation during inspect',
        )
        parser.add_argument(
            '--watch',
            action='store_true',
            help='Continuous realtime refresh for live command',
        )
        parser.add_argument(
            '--dashboard',
            action='store_true',
            help='Alias for the dashboard command',
        )
        parser.add_argument(
            '--port',
            type=int,
            default=5003,
            help='Dashboard port (default: 5003)',
        )
        parser.add_argument(
            '--no-relay',
            action='store_true',
            help='Skip upstream WebSocket relay in dashboard',
        )

        args = parser.parse_args()

        if args.config:
            load_config_file(args.config)

        setup_marker = Path.home() / '.guardian_agent' / '.setup_done'
        if not setup_marker.exists():
            self.ui.show_welcome()
            setup_marker.parent.mkdir(parents=True, exist_ok=True)
            setup_marker.touch()

        if args.command == 'discover':
            self.command_discover()
        elif args.command == 'live':
            self.command_live(watch=args.watch)
        elif args.command == 'scan':
            self.command_scan(args.model)
        elif args.command == 'monitor':
            self.command_monitor()
        elif args.command == 'map':
            self.command_map(args.model)
        elif args.command == 'inspect':
            self.command_inspect(args.model, demo=not args.no_demo)
        elif args.command == 'risk':
            self.command_risk(args.model)
        elif args.command == 'alerts':
            self.command_alerts(all_alerts=args.all_alerts)
        elif args.command == 'dashboard' or args.dashboard:
            self.command_dashboard(port=args.port, no_relay=args.no_relay)
        elif args.command == 'help':
            self.ui.show_welcome()


def main():
    cli = GuardianCLI()
    cli.run()


if __name__ == "__main__":
    main()
