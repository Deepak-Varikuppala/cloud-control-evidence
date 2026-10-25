"""Command line interface.

cce run       test the controls against an AWS account and write evidence
cce report    build the Excel workpaper for a period from saved evidence
cce drift     list what changed between observations
cce verify    confirm saved evidence has not been altered
cce controls  print the control matrix
cce tls       probe external endpoints' TLS directly
cce demo      run everything against a simulated account, no AWS needed
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .models import CheckResult, Status

COLOURS = {"PASS": "32", "FAIL": "31", "ERROR": "33", "N/A": "90"}


def _colour(text: str, status: str) -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text
    return f"\033[{COLOURS.get(status, '0')}m{text}\033[0m"


def print_results(results: list[CheckResult]) -> None:
    width = max(len(r.control.title) for r in results)
    for r in results:
        status = r.status.value
        line = f"  {r.control.control_id:<7} {r.control.title:<{width}}  {status:<5}  "
        print(_colour(line, status) + r.outcome.summary)
        for e in r.outcome.exceptions:
            print(f"            - {e.resource} [{e.region}]: {e.detail}")
        if r.error:
            print(f"            ! {r.error}")
    counts = {s.value: sum(1 for r in results if r.status is s) for s in Status}
    print("\n  " + "   ".join(f"{k}: {v}" for k, v in counts.items()))


def _parse_date(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _regions(session, args) -> list[str]:
    if args.all_regions:
        ec2 = session.client("ec2", region_name=session.region_name or "eu-west-2")
        return sorted(
            r["RegionName"]
            for r in ec2.describe_regions(
                Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}]
            )["Regions"]
        )
    if args.regions:
        return [r.strip() for r in args.regions.split(",") if r.strip()]
    return [session.region_name or "eu-west-2"]


def cmd_run(args: argparse.Namespace) -> int:
    import boto3

    from .context import AwsContext, Thresholds
    from .evidence import write_run
    from .registry import get_controls
    from .runner import run_controls

    session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
    thresholds = Thresholds(
        unused_credential_days=args.unused_days,
        key_rotation_days=args.rotation_days,
        min_password_length=args.min_password_length,
        password_reuse_prevention=args.password_reuse,
        certificate_warning_days=args.cert_warning_days,
    )
    ctx = AwsContext(
        session=session,
        regions=_regions(session, args),
        thresholds=thresholds,
        endpoints=args.endpoint or [],
    )
    controls = get_controls(args.controls.split(",") if args.controls else None)
    print(
        f"Testing {len(controls)} controls in account {ctx.account_id}, "
        f"regions: {', '.join(ctx.regions)}\n"
    )
    results = run_controls(ctx, controls)
    run_dir = write_run(results, ctx, Path(args.evidence))
    print_results(results)
    print(f"\n  Evidence written to {run_dir}")
    if args.strict and any(r.status in (Status.FAIL, Status.ERROR) for r in results):
        return 1
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .drift import filter_period
    from .evidence import load_runs
    from .report import build_workpaper

    runs = load_runs(Path(args.evidence))
    if args.account:
        runs = [r for r in runs if r.account_id == args.account]
    runs = filter_period(
        runs,
        _parse_date(args.since) if args.since else None,
        _parse_date(args.until) if args.until else None,
    )
    if not runs:
        print("No evidence found for that account and period.", file=sys.stderr)
        return 1
    accounts = {r.account_id for r in runs}
    if len(accounts) > 1:
        print(
            f"Evidence covers more than one account ({', '.join(sorted(accounts))}). "
            "Choose one with --account.",
            file=sys.stderr,
        )
        return 1
    out = Path(args.out or f"workpaper-{runs[-1].run_id}.xlsx")
    build_workpaper(runs, out, title=args.title)
    tampered = [r.run_id for r in runs if not r.intact]
    print(f"Workpaper covering {len(runs)} observation(s) written to {out}")
    if tampered:
        print(
            f"WARNING: evidence failed integrity checks for: {', '.join(tampered)}", file=sys.stderr
        )
        return 1
    return 0


def cmd_drift(args: argparse.Namespace) -> int:
    from .drift import changes
    from .evidence import load_runs

    runs = load_runs(Path(args.evidence))
    if args.account:
        runs = [r for r in runs if r.account_id == args.account]
    if len(runs) < 2:
        print("At least two observations are needed to show changes.")
        return 0
    found = changes(runs)
    if not found:
        print(f"No changes across {len(runs)} observations.")
    for c in found:
        print(f"{c.to_run}  {c.control_id}  {c.title}\n    {c.describe()}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    from .evidence import MANIFEST, verify_run

    target = Path(args.path)
    run_dirs = (
        [target]
        if (target / MANIFEST).exists()
        else sorted(p.parent for p in target.glob(f"*/{MANIFEST}"))
    )
    if not run_dirs:
        print(f"No evidence runs found under {target}", file=sys.stderr)
        return 1
    failed = False
    for run_dir in run_dirs:
        problems = verify_run(run_dir)
        if problems:
            failed = True
            print(_colour(f"FAIL  {run_dir.name}", "FAIL"))
            for p in problems:
                print(f"      {p}")
        else:
            print(_colour(f"OK    {run_dir.name}", "PASS"))
    return 1 if failed else 0


def cmd_controls(args: argparse.Namespace) -> int:
    from .registry import all_controls
    from .report import control_matrix_markdown

    controls = [c for c, _ in all_controls()]
    if args.markdown:
        print(
            control_matrix_markdown(controls, detailed=args.detailed),
            end="" if args.detailed else "\n",
        )
    else:
        print(f"{'ID':<7} {'Risk':<7} {'CIS ref':<20} Title")
        for c in controls:
            print(f"{c.control_id:<7} {c.risk.value:<7} {c.cis_reference:<20} {c.title}")
    return 0


def cmd_tls(args: argparse.Namespace) -> int:
    from .tls_probe import probe

    print(json.dumps([probe(e).to_dict() for e in args.endpoints], indent=2))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run_demo

    return run_demo(Path(args.out))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cce", description="Automated, re-performable control evidence for AWS."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="log each step")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="test the controls and write evidence")
    run.add_argument("--profile", help="AWS CLI profile to use")
    run.add_argument("--regions", help="comma separated regions (default: profile region)")
    run.add_argument("--all-regions", action="store_true", help="every enabled region")
    run.add_argument("--controls", help="comma separated control ids (default: all)")
    run.add_argument(
        "--endpoint", action="append", help="host[:port] to probe for CRY-05, repeatable"
    )
    run.add_argument("--evidence", default="evidence", help="evidence folder (default: evidence)")
    run.add_argument("--strict", action="store_true", help="exit 1 if any control fails or errors")
    run.add_argument("--unused-days", type=int, default=45)
    run.add_argument("--rotation-days", type=int, default=90)
    run.add_argument("--min-password-length", type=int, default=14)
    run.add_argument("--password-reuse", type=int, default=24)
    run.add_argument("--cert-warning-days", type=int, default=30)
    run.set_defaults(func=cmd_run)

    report = sub.add_parser("report", help="build the Excel workpaper for a period")
    report.add_argument("--evidence", default="evidence")
    report.add_argument("--account", help="AWS account id, if evidence covers several")
    report.add_argument("--since", help="start of period, e.g. 2026-11-01")
    report.add_argument("--until", help="end of period, e.g. 2026-11-30")
    report.add_argument("--out", help="output path (default: workpaper-<latest run>.xlsx)")
    report.add_argument("--title", default="AWS Control Evidence Workpaper")
    report.set_defaults(func=cmd_report)

    drift = sub.add_parser("drift", help="list changes between observations")
    drift.add_argument("--evidence", default="evidence")
    drift.add_argument("--account")
    drift.set_defaults(func=cmd_drift)

    verify = sub.add_parser("verify", help="check evidence has not been altered")
    verify.add_argument(
        "path", nargs="?", default="evidence", help="evidence folder or a single run folder"
    )
    verify.set_defaults(func=cmd_verify)

    controls = sub.add_parser("controls", help="print the control matrix")
    controls.add_argument("--markdown", action="store_true")
    controls.add_argument("--detailed", action="store_true", help="full matrix document")
    controls.set_defaults(func=cmd_controls)

    tls = sub.add_parser("tls", help="probe endpoints' TLS directly")
    tls.add_argument("endpoints", nargs="+", help="host[:port]")
    tls.set_defaults(func=cmd_tls)

    demo = sub.add_parser("demo", help="run against a simulated account, no AWS needed")
    demo.add_argument("--out", default="demo-output")
    demo.set_defaults(func=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s %(message)s"
    )
    try:
        return args.func(args)
    except KeyError as err:
        print(str(err).strip("'\""), file=sys.stderr)
        return 2
    except Exception as err:  # noqa: BLE001
        from botocore.exceptions import NoCredentialsError, ProfileNotFound

        if isinstance(err, (NoCredentialsError, ProfileNotFound)):
            print(f"AWS credentials problem: {err}. See docs/aws-setup.md.", file=sys.stderr)
            return 2
        raise


if __name__ == "__main__":
    sys.exit(main())
