"""
visualize.py
------------
Renders the escalation graph two ways:
  1. An interactive HTML graph (pyvis) you can open in a browser and click
     through.
  2. A colour-coded summary table in the terminal (rich).
"""

from pyvis.network import Network
from rich.console import Console
from rich.table import Table
from rich import box

from .graph_builder import OWNER_ROOT

SEVERITY_COLOR = {
    "Critical": "#D13438",
    "High": "#FF8C00",
    "Medium": "#FFC83D",
    "Info": "#9CA3AF",
}
KIND_COLOR = {
    "user": "#4C8BF5",
    "service_principal": "#8E44AD",
    "managed_identity": "#16A085",
    "group": "#546E7A",
    "terminal": "#111111",
}


def render_html(g, snapshot, out_path="azureescalate_graph.html"):
    net = Network(height="800px", width="100%", directed=True,
                   bgcolor="#0B0E14", font_color="#E8EAED", notebook=False,
                   cdn_resources="in_line")
    net.barnes_hut(gravity=-6000, spring_length=180, spring_strength=0.02,
                   damping=0.25, overlap=0)

    for node, data in g.nodes(data=True):
        if node == OWNER_ROOT:
            label = "\U0001F451  Subscription Owner"
            color = KIND_COLOR["terminal"]
            size = 46
            shape = "diamond"
        else:
            ident = snapshot.identity(node)
            label = ident.display_name if ident else node
            color = KIND_COLOR.get(data.get("kind", "user"), "#4C8BF5")
            size = 30
            shape = "dot"
        net.add_node(node, label=label, color=color, size=size, shape=shape,
                     title=f"{label}  [{data.get('kind','')}]")

    for u, v, data in g.edges(data=True):
        sev = data.get("severity", "Info")
        color = SEVERITY_COLOR.get(sev, "#9CA3AF")
        label = data.get("rule_id", "")
        title = data.get("label", f"{data.get('rule_id')} ({sev})")
        width = {"Critical": 4, "High": 3, "Medium": 2, "Info": 1}.get(sev, 1)
        net.add_edge(u, v, color=color, width=width, label=label, title=title,
                     arrows="to")

    net.set_options("""
    {
      "edges": {"smooth": {"type": "dynamic"}, "font": {"size": 11, "color": "#E8EAED", "strokeWidth": 0}},
      "nodes": {"font": {"size": 16, "color": "#E8EAED"}},
      "physics": {"stabilization": {"iterations": 200}}
    }
    """)
    net.write_html(out_path, open_browser=False, notebook=False)

    # pyvis does not auto-fit the camera after the physics simulation settles,
    # so the graph can open scrolled off-centre. Inject a small auto-fit hook.
    with open(out_path, "r", encoding="utf-8") as f:
        html = f.read()
    autofit_js = (
        "\n<script>"
        "window.addEventListener('load', function () {"
        "  var tryFit = setInterval(function () {"
        "    if (typeof network !== 'undefined') {"
        "      network.once('stabilizationIterationsDone', function () { network.fit({animation: true}); });"
        "      network.on('stabilized', function () { network.fit({animation: false}); });"
        "      clearInterval(tryFit);"
        "    }"
        "  }, 100);"
        "});"
        "</script>\n"
    )
    html = html.replace("</body>", autofit_js + "</body>")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)

    return out_path


def print_report(paths, snapshot):
    console = Console(record=True, width=118)
    console.rule("[bold]AzureEscalate - Privilege Escalation Path Report[/bold]")
    console.print(f"Subscription: [bold]{snapshot.subscription_name}[/bold]\n")

    if not paths:
        console.print("[green]No escalation paths to Owner were found.[/green]")
        return console

    table = Table(box=box.SIMPLE_HEAVY, show_lines=True)
    table.add_column("#", style="dim", width=3)
    table.add_column("Identity", style="bold")
    table.add_column("Hops", justify="center")
    table.add_column("Path")
    table.add_column("Worst severity")

    for i, p in enumerate(paths, 1):
        hop_labels = []
        worst = "Info"
        order = ["Info", "Medium", "High", "Critical"]
        for h in p["hops"]:
            hop_labels.append(f"{h['rule_id']} ({h['severity']})")
            if order.index(h["severity"]) > order.index(worst):
                worst = h["severity"]
        color = {"Critical": "red", "High": "orange3", "Medium": "yellow", "Info": "grey70"}[worst]
        table.add_row(str(i), p["display_name"], str(p["hop_count"]),
                      " -> ".join(hop_labels), f"[{color}]{worst}[/{color}]")

    console.print(table)
    console.print(
        "\n[bold]Fastest path to full compromise:[/bold] "
        f"{paths[0]['display_name']} -> Owner in {paths[0]['hop_count']} hop(s).\n"
    )
    return console
