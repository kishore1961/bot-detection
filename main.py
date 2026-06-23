#!/usr/bin/env python3
"""
botmgmt-detect: Bot Management Detection Tool
Detects bot management presence through behavioral analysis
"""

import argparse
import sys
import json
import asyncio
from orchestrator import Orchestrator


def parse_args():
    parser = argparse.ArgumentParser(
        prog="botmgmt-detect",
        description="Detect bot management systems through behavioral analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  botmgmt-detect https://example.com
  botmgmt-detect https://example.com --verbose
  botmgmt-detect https://example.com --output json --outfile report.json
  botmgmt-detect https://example.com --modules fingerprint,events,cookies
  botmgmt-detect https://example.com --timeout 60 --headed
        """
    )

    parser.add_argument(
        "url",
        help="Target URL to analyze"
    )

    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        default=False,
        help="Enable verbose output"
    )

    parser.add_argument(
        "--output", "-o",
        choices=["console", "json"],
        default="console",
        help="Output format (default: console)"
    )

    parser.add_argument(
        "--outfile", "-f",
        default=None,
        help="Write report to file"
    )

    parser.add_argument(
        "--timeout", "-t",
        type=int,
        default=45,
        help="Overall timeout in seconds (default: 45)"
    )

    parser.add_argument(
        "--headed",
        action="store_true",
        default=False,
        help="Run browser in headed mode (visible)"
    )

    parser.add_argument(
        "--modules", "-m",
        default=None,
        help="Comma-separated list of modules to run (default: all). "
             "Options: response_diff,js_behavior,cookies,fingerprint,"
             "events,network,challenge,tls"
    )
    # Add this argument in parse_args():

    parser.add_argument(
        "--mode",
        choices=["passive", "active"],
        default="passive",
        help="Detection mode. passive=detect+assess, active=detect+assess+bypass testing (default: passive)"
    )

    parser.add_argument(
        "--skip-browser",
        action="store_true",
        default=False,
        help="Skip browser-based modules (only run HTTP-level tests)"
    )

    return parser.parse_args()


def main():
    args = parse_args()

    # Parse modules
    selected_modules = None
    if args.modules:
        selected_modules = [m.strip() for m in args.modules.split(",")]

    # Create orchestrator
    orchestrator = Orchestrator(
        url=args.url,
        verbose=args.verbose,
        timeout=args.timeout,
        headed=args.headed,
        selected_modules=selected_modules,
        skip_browser=args.skip_browser,
        output_format=args.output
    )

    # Run
    try:
        results = asyncio.run(orchestrator.run())
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Fatal error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)

    # Output
    if args.output == "json":
        report = json.dumps(results, indent=2, default=str)
        if args.outfile:
            with open(args.outfile, "w") as f:
                f.write(report)
            print(f"[+] Report written to {args.outfile}")
        else:
            print(report)
    else:
        # Console output handled by orchestrator
        if args.outfile:
            with open(args.outfile, "w") as f:
                f.write(json.dumps(results, indent=2, default=str))
            print(f"\n[+] JSON data also written to {args.outfile}")


if __name__ == "__main__":
    main()