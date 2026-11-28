"""Interactive guided menu: type `pyhunter` with no arguments.

Every action asks simple questions, then builds the same command line you could type yourself,
shows it ("Equivalent command"), and runs it through the normal CLI. So the menu is also a
way to learn the commands.
"""
from __future__ import annotations

import os
import shlex
import sys
import tempfile
import webbrowser
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .hunter_art import compact_art, full_art

try:  # arrow-key menus when available and running in a real terminal
    import questionary
except ImportError:  # fallback: numbered choices
    questionary = None

ART = r"""
    ____        __  __            __
   / __ \__  __/ / / /_  ______  / /____  _____
  / /_/ / / / / /_/ / / / / __ \/ __/ _ \/ ___/
 / ____/ /_/ / __  / /_/ / / / / /_/  __/ /
/_/    \__, /_/ /_/\__,_/_/ /_/\__/\___/_/
      /____/
"""
TAGLINE = "detect  >  reconstruct  >  prove"
SKIP_DIRS = {".venv", "venv", ".git", "node_modules", "__pycache__", ".pytest_cache", "site-packages"}
BACK = "__back__"
console = Console()


# ----------------------------------------------------------------------------- UI layer
class Ui:
    """Prompts. Tests replace this class with a scripted one."""

    def select(self, message: str, choices: list[tuple[str, str]], default: str | None = None) -> str:
        if questionary is not None and sys.stdin.isatty() and sys.stdout.isatty():
            items = [questionary.Choice(title=label, value=value) for value, label in choices]
            dflt = next((i for i in items if i.value == default), None)
            answer = questionary.select(message, choices=items, default=dflt,
                                        instruction="(arrow keys, Enter to select)").ask()
            if answer is None:  # Ctrl-C
                raise KeyboardInterrupt
            return answer
        console.print(f"\n[bold]{message}[/bold]")
        for n, (_, label) in enumerate(choices, start=1):
            console.print(f"  [cyan]{n}[/cyan]. {label}")
        while True:
            raw = console.input("Choose a number: ").strip()
            if raw.isdigit() and 1 <= int(raw) <= len(choices):
                return choices[int(raw) - 1][0]
            console.print("[red]Not a valid choice.[/red]")

    def text(self, message: str, default: str = "") -> str:
        if questionary is not None and sys.stdin.isatty() and sys.stdout.isatty():
            answer = questionary.text(message, default=default).ask()
            if answer is None:
                raise KeyboardInterrupt
            return answer.strip()
        suffix = f" [{default}]" if default else ""
        return console.input(f"{message}{suffix}: ").strip() or default

    def confirm(self, message: str, default: bool = True) -> bool:
        if questionary is not None and sys.stdin.isatty() and sys.stdout.isatty():
            answer = questionary.confirm(message, default=default).ask()
            if answer is None:
                raise KeyboardInterrupt
            return bool(answer)
        raw = console.input(f"{message} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
        return default if not raw else raw.startswith("y")

    def pause(self) -> None:
        console.input("\n[dim]Press Enter to return to the menu...[/dim]")


# ------------------------------------------------------------------------------ helpers
def banner() -> None:
    """Hunter (half-size art) on the left, logo on the right; narrow terminals get the logo only."""
    art = Text(ART.strip("\n"), style="bold cyan")
    title = Text.assemble(art, "\n\n", (f"  {TAGLINE}", "bold white"), (f"      v{__version__}", "dim"))
    hunter = compact_art()
    hunter_width = max(len(line) for line in hunter)
    logo_width = max(len(line) for line in ART.strip("\n").splitlines())
    if console.width >= hunter_width + logo_width + 14:
        grid = Table.grid(padding=(0, 3))
        grid.add_column(vertical="middle")
        grid.add_column(vertical="middle")
        grid.add_row(Text("\n".join(hunter), style="yellow"), title)
        console.print(Panel(grid, border_style="cyan", padding=(0, 2)))
    else:
        console.print(Panel(title, border_style="cyan", padding=(0, 2)))


def show_about() -> None:
    """Full-size hunter when the terminal is big enough, the half-size one otherwise."""
    full = full_art()
    big = console.width >= max(len(line) for line in full) + 6
    lines = full if big else compact_art()
    console.print(Panel(Text("\n".join(lines), style="yellow"), border_style="cyan",
                        title=f"PyHunter v{__version__}", subtitle=TAGLINE, padding=(0, 2)))
    console.print("Offline attack detection, incident reconstruction, and rules that measure their own blind spots.\n"
                  "TEK-UP University, CyberOps project (ING-5-SSIR-S9-P3).")
    if not big:
        console.print("[dim]Make the terminal window wider (about 90 columns) to see the full-size hunter.[/dim]")


def find_files(patterns: list[str], roots: list[Path] | None = None, max_depth: int = 3,
               limit: int = 12) -> list[Path]:
    """Files matching the patterns under the roots, newest first, skipping tool folders."""
    found: dict[Path, float] = {}
    for root in roots or [Path.cwd()]:
        root = Path(root)
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            depth = len(Path(dirpath).relative_to(root).parts)
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS] if depth < max_depth else []
            for name in filenames:
                p = Path(dirpath) / name
                if any(p.match(pat) for pat in patterns):
                    found[p] = p.stat().st_mtime
    return sorted(found, key=found.get, reverse=True)[:limit]


def _rel(p: Path) -> str:
    try:
        return str(p.relative_to(Path.cwd()))
    except ValueError:
        return str(p)


class Session:
    def __init__(self, ui: Ui):
        self.ui = ui
        self.last_analysis: str | None = None

    # ---- generic building blocks
    def pick_file(self, label: str, patterns: list[str], optional: bool = False) -> str | None:
        files = find_files(patterns)
        choices = [(str(f), _rel(f)) for f in files]
        choices.append(("__type__", "Type a path..."))
        if optional:
            choices.append(("__none__", "None (skip)"))
        while True:
            value = self.ui.select(label, choices)
            if value == "__none__":
                return None
            if value == "__type__":
                value = self.ui.text("Path")
            if value and Path(value).exists():
                return value
            console.print(f"[red]File not found: {value}[/red]")

    def pick_scenarios(self, label: str = "Scenarios to use") -> str | None:
        default = Path("scenarios")
        if default.is_dir():
            choices = [(str(default), "All scenarios in ./scenarios (recommended)"), ("__type__", "Another folder or file...")]
            value = self.ui.select(label, choices)
            return self.ui.text("Path") if value == "__type__" else value
        console.print("[yellow]No ./scenarios folder here.[/yellow]")
        value = self.ui.text("Path to a scenario file or folder")
        return value or None

    def run(self, argv: list[str]) -> int:
        from .cli import main

        console.print(f"\n[dim]Equivalent command:[/dim] [bold]pyhunter {shlex.join(argv)}[/bold]\n")
        try:
            code = main(argv)
        except SystemExit as exc:  # argparse errors
            code = int(exc.code or 0)
        return code

    # ---- actions
    def act_analyze(self, pcap: str | None = None, logs: list[str] | None = None) -> None:
        if pcap is None and logs is None:
            console.print("[dim]Pick the evidence to analyze. Skip what you do not have.[/dim]")
            pcap = self.pick_file("Network capture (PCAP)", ["*.pcap", "*.pcapng"], optional=True)
            logs = []
            while True:
                log = self.pick_file("Log file (auth.log or Windows EVTX/XML)" + (" - add another?" if logs else ""),
                                     ["*.log", "*.xml", "*.evtx"], optional=True)
                if not log:
                    break
                logs.append(log)
                if not self.ui.confirm("Add another log file?", default=False):
                    break
        if not pcap and not logs:
            console.print("[yellow]Nothing to analyze.[/yellow]")
            return
        mode = self.ui.select("IOC enrichment (VirusTotal)", [
            ("skip", "Skip enrichment (fastest)"),
            ("offline", "Offline: use the local cache only"),
            ("online", "Online: query VirusTotal (needs VT_API_KEY)")], default="skip")
        out = "out/last_analysis.json"
        Path("out").mkdir(exist_ok=True)
        if mode == "online" and not os.environ.get("VT_API_KEY"):
            console.print(Panel("VT_API_KEY is not set, so VirusTotal cannot be queried.\n"
                                "Get a free key at virustotal.com (profile > API key), then in PowerShell:\n"
                                "  $env:VT_API_KEY = \"your-key\"      (this terminal only)\n"
                                "  python -m pyhunter vt-check          (to test it)\n"
                                "Continuing with the offline cache for now.", border_style="yellow"))
            mode = "offline"
        argv = ["analyze"]
        if pcap:
            argv += ["--pcap", pcap]
        for lg in logs or []:
            argv += ["--log", lg]
        argv += {"skip": ["--no-enrich"], "offline": ["--offline"], "online": []}[mode]
        argv += ["--out", out]
        year = str(datetime.now().year)
        if any(Path(lg).suffix == ".log" for lg in logs or []):
            year = self.ui.text("Year of the auth.log timestamps (the log has none)", default=year)
            argv += ["--year", year]
            tz = self.ui.text("UTC offset of the machine that wrote the log, e.g. +01:00 (empty = UTC)", default="")
            if tz and tz.strip():
                argv += ["--tz", tz.strip()]
        code = self.run(argv)
        if Path(out).exists():
            self.last_analysis = out
            status = {0: "[green]No high-severity findings.[/green]",
                      1: "[bold red]High or critical findings detected.[/bold red]"}.get(code, "")
            console.print(status)
            if self.ui.confirm("Create the HTML report and open it?", default=True):
                self.act_report(open_after=True)

    def act_report(self, open_after: bool = False) -> None:
        src = self.last_analysis or self.pick_file("Analysis file", ["*analysis*.json"])
        if not src:
            return
        out = "out/report"
        if self.run(["report", "--input", src, "--out", out]) == 0:
            path = Path(out) / "report.html"
            if open_after or self.ui.confirm("Open the report in your browser?", default=True):
                webbrowser.open(path.resolve().as_uri())

    def act_export(self) -> None:
        src = self.last_analysis or self.pick_file("Analysis file", ["*analysis*.json"])
        if src:
            Path("out").mkdir(exist_ok=True)
            self.run(["export", "--input", src, "--format", "soar", "--out", "out/soar_alerts.json"])

    def act_capture(self) -> None:
        from .capture import list_interfaces

        console.print(Panel("Recording network traffic. Do this only on [bold]your own isolated lab[/bold].\n"
                            "It needs Administrator/root (and Npcap on Windows).", border_style="yellow"))
        try:
            ifaces = list_interfaces()
        except Exception as exc:  # scapy/driver problems
            console.print(f"[red]Cannot list interfaces: {exc}[/red]")
            return
        from .capture import rank_interfaces

        ranked = rank_interfaces(ifaces)
        choices = []
        for i in ranked:
            tag = "  <- recommended" if i["rank"] == 0 else f"  ({i['note']})"
            choices.append(((i["description"] or i["name"]), f"{i['description'] or i['name']}  {i['ip']}{tag}".strip()))
        choices.append(("__type__", "Type an interface name..."))
        console.print("[dim]Tip: pick your real Wi-Fi or Ethernet adapter, and generate traffic while it records "
                      "(browse, ping, or run your lab attack).[/dim]")
        iface = self.ui.select("Interface to record", choices)
        if iface == "__type__":
            iface = self.ui.text("Interface name")
        duration = self.ui.select("How long?", [("30", "30 seconds"), ("60", "1 minute"),
                                                ("300", "5 minutes"), ("custom", "Custom...")], default="60")
        if duration == "custom":
            duration = self.ui.text("Seconds (1-3600)", default="60")
        bpf = self.ui.text("Filter (BPF, optional, for example: tcp port 22)", default="")
        if not self.ui.confirm("Is this your own isolated lab network, and are you authorized to record it?",
                               default=False):
            console.print("[yellow]Capture cancelled.[/yellow]")
            return
        Path("out").mkdir(exist_ok=True)
        out = f"out/capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
        argv = ["capture", "--iface", iface, "--duration", duration, "--lab", "--out", out]
        if bpf:
            argv += ["--filter", bpf]
        if self.run(argv) == 0 and Path(out).exists() and self.ui.confirm("Analyze this capture now?", default=True):
            self.act_analyze(pcap=out, logs=[])

    def act_simulate(self) -> None:
        scenario = self.pick_file("Scenario to simulate", ["scenarios/*.yaml", "*.yaml"])
        if not scenario:
            return
        out = self.ui.text("Output folder", default=f"out/{Path(scenario).stem}")
        if self.run(["simulate", scenario, "--out", out]) == 0 and self.ui.confirm("Analyze these files now?", default=True):
            o = Path(out)
            logs = [str(o / n) for n in ("auth.log", "security.xml") if (o / n).exists()]
            pcap = str(o / "capture.pcap") if (o / "capture.pcap").exists() else None
            self.act_analyze(pcap=pcap, logs=logs)

    def act_test_rules(self) -> None:
        sc = self.pick_scenarios()
        if sc:
            self.run(["test-rules", "--scenarios", sc])

    def _rules(self, tunable: bool = False, sweepable: bool = False) -> list[dict]:
        from .blindspots import SWEEPS
        from .rules import load_rules

        rules = load_rules()
        if tunable:
            rules = [r for r in rules if r["detector"] != "success_after"]
        if sweepable:
            rules = [r for r in rules if r["kind"] in SWEEPS]
        return rules

    def act_blindspots(self) -> None:
        rules = self._rules(sweepable=True)
        choices = [("__all__", "All rules (recommended)")] + [(r["id"], f"{r['id']}  {r['title']}") for r in rules]
        rid = self.ui.select("Which rule?", choices)
        self.run(["blindspots"] + ([] if rid == "__all__" else ["--rule", rid]))

    def act_tune(self) -> None:
        rules = self._rules(tunable=True)
        rid = self.ui.select("Which rule to tune?", [(r["id"], f"{r['id']}  {r['title']}") for r in rules],
                             default="BF-001")
        sc = self.pick_scenarios()
        if sc:
            self.run(["tune", "--rule", rid, "--scenarios", sc])

    def act_coverage(self) -> None:
        argv = ["coverage"]
        sc = None
        if self.ui.confirm("Also measure recall on the scenarios? (a bit slower, more informative)", default=True):
            sc = self.pick_scenarios()
        if sc:
            argv += ["--scenarios", sc]
        if self.ui.confirm("Write an ATT&CK Navigator layer file?", default=True):
            Path("out").mkdir(exist_ok=True)
            argv += ["--navigator", "out/attack_layer.json"]
        self.run(argv)

    def act_demo(self) -> None:
        console.print("[dim]Full tour: simulate, analyze, report, score, blind spots.[/dim]")
        scenario = Path("scenarios/sc01_full_attack_low.yaml")
        if not scenario.exists():
            console.print("[yellow]scenarios/sc01_full_attack_low.yaml not found: run this from the project folder.[/yellow]")
            return
        out = Path("out/demo")
        steps = [["simulate", str(scenario), "--out", str(out / "low")],
                 ["analyze", "--pcap", str(out / "low/capture.pcap"), "--log", str(out / "low/auth.log"),
                  "--log", str(out / "low/security.xml"), "--year", "2026", "--no-enrich",
                  "--out", str(out / "analysis.json")],
                 ["report", "--input", str(out / "analysis.json"), "--out", str(out / "report")],
                 ["test-rules", "--scenarios", "scenarios"],
                 ["blindspots"]]
        for argv in steps:
            self.run(argv)
        self.last_analysis = str(out / "analysis.json")
        console.print(f"\n[green]Done.[/green] Report: {out / 'report' / 'report.html'}")

    def act_about(self) -> None:
        show_about()

    def act_help(self) -> None:
        t = Table(title="Command line cheat sheet", show_lines=False)
        t.add_column("Command", style="bold cyan")
        t.add_column("What it does")
        rows = [("pyhunter analyze --pcap F --log F", "Detect attacks and rebuild the incident"),
                ("pyhunter capture --iface X --lab", "Record traffic from your own lab"),
                ("pyhunter simulate SCENARIO --out DIR", "Generate a labeled attack for testing"),
                ("pyhunter test-rules --scenarios DIR", "Score every rule (precision, recall)"),
                ("pyhunter blindspots", "Find how stealthy an attacker can be"),
                ("pyhunter tune --rule ID --scenarios DIR", "Find better thresholds"),
                ("pyhunter coverage --navigator F", "ATT&CK coverage and Navigator layer"),
                ("pyhunter report --input F --out DIR", "HTML and JSON report"),
                ("pyhunter export --input F --format soar", "Alerts for the SOAR playbook")]
        for r in rows:
            t.add_row(*r)
        console.print(t)
        console.print("Each menu action prints its equivalent command, so you can reuse it in scripts.")

    # ---- main loop
    def loop(self) -> int:
        actions = [
            ("analyze", "Analyze evidence (PCAP, auth.log, EVTX)", self.act_analyze),
            ("capture", "Capture traffic from my lab network", self.act_capture),
            ("simulate", "Simulate an attack scenario", self.act_simulate),
            ("test", "Test my detection rules (precision, recall)", self.act_test_rules),
            ("blind", "Find my rules' blind spots", self.act_blindspots),
            ("tune", "Tune a rule (threshold and window)", self.act_tune),
            ("coverage", "ATT&CK coverage matrix", self.act_coverage),
            ("report", "Create an HTML/JSON report from the last analysis", self.act_report),
            ("export", "Export alerts for the SOAR playbook", self.act_export),
            ("demo", "Run the full demo tour", self.act_demo),
            ("help", "Command line cheat sheet", self.act_help),
            ("about", "About PyHunter (meet the hunter)", self.act_about),
        ]
        table = {k: fn for k, _, fn in actions}
        choices = [(k, label) for k, label, _ in actions] + [("quit", "Quit")]
        while True:
            banner()
            if self.last_analysis:
                console.print(f"[dim]Last analysis: {self.last_analysis}[/dim]")
            try:
                key = self.ui.select("What do you want to do?", choices)
            except (KeyboardInterrupt, EOFError):
                key = "quit"
            if key == "quit":
                console.print("[cyan]Bye.[/cyan]")
                return 0
            try:
                table[key]()
            except (KeyboardInterrupt, EOFError):
                console.print("\n[yellow]Cancelled.[/yellow]")
            except Exception as exc:  # keep the menu alive whatever happens
                from .schema import PyHunterError

                style = "red" if isinstance(exc, (PyHunterError, ValueError, KeyError, FileNotFoundError)) else "bold red"
                console.print(f"[{style}]error: {exc}[/{style}]")
            try:
                self.ui.pause()
            except (KeyboardInterrupt, EOFError):
                return 0


def interactive(ui: Ui | None = None) -> int:
    return Session(ui or Ui()).loop()
