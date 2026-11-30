"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .analysis import analyze
from .edges import EDGES
from .generator import DEFAULT_MISCONFIGS, DOMAIN, SIZES, generate
from .graph_io import GraphFormatError, load, save
from .pathfinding import distances_to_targets, path_from
from .reporters import format_path, to_json, to_markdown, to_text

FORMATS = ("text", "json", "markdown")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adpath",
        description="Find and explain attack paths in an Active Directory graph. "
        "Works on JSON files only; it never connects to a directory.",
    )
    parser.add_argument("--version", action="version", version=f"adpath {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="create a synthetic domain to practise on")
    gen.add_argument("-o", "--output", required=True, help="JSON file to write")
    gen.add_argument("--size", choices=tuple(SIZES), default="small")
    gen.add_argument("--seed", type=int, default=1, help="same seed, same domain")
    gen.add_argument("--misconfigs", type=int, metavar="N",
                     help="how many misconfigurations to plant (0 = a clean domain)")

    paths = sub.add_parser("paths", help="show the shortest attack path from an account")
    paths.add_argument("file")
    paths.add_argument("--from", dest="source", metavar="NAME", help="start here (default: owned accounts)")
    paths.add_argument("--to", metavar="NAME", help="end here (default: any high-value target)")
    paths.add_argument("-v", "--verbose", action="store_true", help="add detection and fix advice")

    ana = sub.add_parser("analyze", help="exposure, choke points and a fix plan")
    ana.add_argument("file")
    ana.add_argument("-f", "--format", choices=FORMATS, default="text")
    ana.add_argument("-o", "--output", help="write the report to a file")
    ana.add_argument("--top", type=int, default=5, help="how many choke points to list")
    ana.add_argument("--max-fixes", type=int, help="show at most this many fix steps")
    ana.add_argument("-v", "--verbose", action="store_true", help="add detection and fix advice")
    ana.add_argument("--fail-on-exposed", action="store_true",
                     help="exit with status 1 if any user can reach a high-value target")

    edges = sub.add_parser("edges", help="explain the relationships (edges) used in the graph")
    edges.add_argument("name", nargs="?", help="show one edge type in detail")
    return parser


def _error(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 2


def _cmd_generate(args: argparse.Namespace) -> int:
    count = DEFAULT_MISCONFIGS[args.size] if args.misconfigs is None else args.misconfigs
    try:
        graph = generate(args.size, args.seed, args.misconfigs)
    except ValueError as exc:
        return _error(str(exc))
    kinds = [n.type for n in graph.nodes.values()]
    meta = {"generator": "adpath", "version": __version__, "domain": DOMAIN, "size": args.size,
            "seed": args.seed, "misconfigs": count}
    save(graph, args.output, meta)
    print(f"Generated a {args.size} domain {DOMAIN}: {kinds.count('User')} users, {kinds.count('Group')} groups, "
          f"{kinds.count('Computer')} computers, {sum(1 for _ in graph.edges())} edges, "
          f"{count} misconfigurations, {len(graph.owned())} owned accounts.")
    print(f"Written to {args.output}")
    return 0


def _cmd_paths(args: argparse.Namespace) -> int:
    graph = load(args.file)
    try:
        sources = [graph.find(args.source)] if args.source else graph.owned()
        targets = {graph.find(args.to)} if args.to else graph.high_value()
    except LookupError as exc:
        return _error(str(exc))
    if not sources:
        return _error("no owned accounts in this file; choose a starting point with --from NAME")
    steps = distances_to_targets(graph, targets)
    for source in sources:
        path = path_from(steps, source)
        if path is None:
            print(f"No attack path from {source} to a high-value target.")
        elif path.hops == 0:
            print(f"{source} is already a target.")
        else:
            print(f"Path from {source}:")
            print("\n".join(format_path(path, args.verbose)))
        print()
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    graph = load(args.file)
    result = analyze(graph, top=args.top, max_fixes=args.max_fixes)
    if args.format == "json":
        report = to_json(result)
    elif args.format == "markdown":
        report = to_markdown(result)
    else:
        report = to_text(result, verbose=args.verbose)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report + "\n", encoding="utf-8")
        print(f"Report written to {out}", file=sys.stderr)
    else:
        print(report)
    return 1 if args.fail_on_exposed and result.exposed else 0


def _cmd_edges(args: argparse.Namespace) -> int:
    if args.name is None:
        for name, info in EDGES.items():
            print(f"{name:<20} {info.summary}")
        print("\nRun 'adpath edges NAME' for details.")
        return 0
    match = next((name for name in EDGES if name.lower() == args.name.lower()), None)
    if match is None:
        return _error(f"unknown edge type {args.name!r} (run 'adpath edges' to list them)")
    info = EDGES[match]
    print(f"{match}\n  Meaning: {info.summary}\n  How it is abused: {info.abuse}")
    print(f"  ATT&CK: {info.technique or 'none (not an action)'}")
    print(f"  Detect: {info.detection}\n  Fix: {info.mitigation}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    handlers = {"generate": _cmd_generate, "paths": _cmd_paths, "analyze": _cmd_analyze, "edges": _cmd_edges}
    try:
        return handlers[args.command](args)
    except GraphFormatError as exc:
        return _error(str(exc))


def run() -> int:
    """Console entry point: like main(), but quiet when the reader closes the pipe."""
    try:
        return main()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
