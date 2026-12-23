"""
cli.py
------
Entrypoint:
    python -m azureescalate --demo
    python -m azureescalate --live --subscription-id <id>
"""

import argparse
import webbrowser
from pathlib import Path

from .demo_data import load_demo_snapshot
from .graph_builder import build_graph, find_escalation_paths
from .visualize import render_html, print_report


def main():
    parser = argparse.ArgumentParser(
        prog="azureescalate",
        description="Find Azure RBAC / Entra ID privilege-escalation paths to Owner.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo", action="store_true",
                       help="Run against the built-in synthetic Contoso dataset (no Azure access needed).")
    mode.add_argument("--live", action="store_true",
                       help="Scan a real subscription (read-only; needs 'Reader' role).")
    parser.add_argument("--subscription-id", help="Required with --live.")
    parser.add_argument("--out", default="azureescalate_graph.html",
                         help="Output path for the interactive graph HTML.")
    parser.add_argument("--open", action="store_true",
                         help="Open the resulting graph in a browser automatically.")
    args = parser.parse_args()

    if args.demo:
        snapshot = load_demo_snapshot()
    else:
        if not args.subscription_id:
            parser.error("--live requires --subscription-id")
        from .live_collector import collect_live_snapshot
        snapshot = collect_live_snapshot(args.subscription_id)

    g, edges = build_graph(snapshot)
    paths = find_escalation_paths(g, snapshot)

    print_report(paths, snapshot)
    out = render_html(g, snapshot, args.out)
    print(f"\nInteractive graph written to: {Path(out).resolve()}")

    if args.open:
        webbrowser.open(f"file://{Path(out).resolve()}")


if __name__ == "__main__":
    main()
