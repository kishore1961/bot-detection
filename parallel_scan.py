#!/usr/bin/env python3
"""
Parallel Bot Management Scanner
Scans multiple websites simultaneously with full CLI flexibility
"""

import subprocess
import multiprocessing as mp
import sys
import time
import argparse
from pathlib import Path


# ═══════════════════════════════════════════════════════════
# YOUR WEBSITE ARRAY - EDIT THIS
# ═══════════════════════════════════════════════════════════

WEBSITES = [
    'https://reddit.com',
    "https://stackoverflow.com",
    "https://github.com",
    "https://reddit.com",
    "https://twitter.com",
    "https://linkedin.com",
    'https://venmo.com',
    "https://youtube.com",
    "https://facebook.com",
    "https://google.com",
]


# ═══════════════════════════════════════════════════════════
# SCANNER FUNCTIONS
# ═══════════════════════════════════════════════════════════

def scan_website(url, cli_args):
    """
    Scan a single website using cli.py
    
    Args:
        url: Website URL to scan
        cli_args: Dict with CLI arguments (mode, verbose, etc.)
    
    Returns:
        dict with results
    """
    print(f"🚀 Starting: {url}")
    
    # Build command
    cmd = [sys.executable, "cli.py", url]
    
    # Add mode
    if cli_args.get("mode"):
        cmd.extend(["--mode", cli_args["mode"]])
    
    # Add verbose
    if cli_args.get("verbose"):
        cmd.append("--verbose")
    
    # Add any other CLI arguments you want to support
    if cli_args.get("headed"):
        cmd.append("--headed")
    
    if cli_args.get("timeout"):
        cmd.extend(["--timeout", str(cli_args["timeout"])])
    
    if cli_args.get("output"):
        cmd.extend(["--output", cli_args["output"]])
    
    if cli_args.get("modules"):
        cmd.extend(["--modules", cli_args["modules"]])
    
    if cli_args.get("skip_browser"):
        cmd.append("--skip-browser")
    
    # Run the scan
    start_time = time.time()
    
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=cli_args.get("scan_timeout", 3600)  # 10 min default
        )
        
        elapsed = time.time() - start_time
        
        if result.returncode == 0:
            print(f"✅ Completed: {url} ({elapsed:.1f}s)")
            return {
                "url": url,
                "status": "success",
                "elapsed": elapsed,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        else:
            print(f"❌ Failed: {url} ({elapsed:.1f}s)")
            if cli_args.get("verbose"):
                print(f"   Error output:\n{result.stderr[:500]}")
            return {
                "url": url,
                "status": "failed",
                "elapsed": elapsed,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "returncode": result.returncode,
            }
    
    except subprocess.TimeoutExpired:
        elapsed = time.time() - start_time
        print(f"⏱️  Timeout: {url} (>{elapsed:.0f}s)")
        return {
            "url": url,
            "status": "timeout",
            "elapsed": elapsed,
        }
    
    except Exception as e:
        elapsed = time.time() - start_time
        print(f"💥 Error: {url} - {e}")
        return {
            "url": url,
            "status": "error",
            "elapsed": elapsed,
            "error": str(e),
        }


def parallel_scan(urls, cli_args, max_workers=None):
    """
    Scan multiple websites in parallel
    
    Args:
        urls: List of URLs to scan
        cli_args: Dict with CLI arguments
        max_workers: Max parallel processes (default: CPU count)
    
    Returns:
        list of results
    """
    if max_workers is None:
        max_workers = min(len(urls), mp.cpu_count())
    
    print(f"\n{'='*70}")
    print(f"  PARALLEL BOT MANAGEMENT SCANNER")
    print(f"{'='*70}")
    print(f"  Total sites:      {len(urls)}")
    print(f"  Mode:             {cli_args.get('mode', 'passive').upper()}")
    print(f"  Verbose:          {'YES' if cli_args.get('verbose') else 'NO'}")
    print(f"  Max parallel:     {max_workers}")
    print(f"  Timeout per site: {cli_args.get('scan_timeout', 3600)}s")
    print(f"{'='*70}\n")
    
    start_time = time.time()
    
    # Create process pool
    with mp.Pool(processes=max_workers) as pool:
        # Start all scans
        results = []
        for url in urls:
            result = pool.apply_async(
                scan_website,
                args=(url, cli_args)
            )
            results.append((url, result))
        
        # Wait for all to complete
        final_results = []
        for url, result in results:
            try:
                final_results.append(result.get())
            except Exception as e:
                print(f"💥 Process error for {url}: {e}")
                final_results.append({
                    "url": url,
                    "status": "process_error",
                    "error": str(e),
                })
    
    total_elapsed = time.time() - start_time
    
    # Print summary
    print_summary(final_results, total_elapsed, urls)
    
    return final_results


def print_summary(results, total_elapsed, urls):
    """Print scan summary"""
    print(f"\n{'='*70}")
    print(f"  SCAN SUMMARY")
    print(f"{'='*70}")
    
    success = sum(1 for r in results if r.get("status") == "success")
    failed = sum(1 for r in results if r.get("status") == "failed")
    timeout = sum(1 for r in results if r.get("status") == "timeout")
    errors = sum(1 for r in results if r.get("status") in ["error", "process_error"])
    
    print(f"  Total sites:      {len(urls)}")
    print(f"  ✅ Success:        {success}")
    print(f"  ❌ Failed:         {failed}")
    print(f"  ⏱️  Timeout:        {timeout}")
    print(f"  💥 Errors:         {errors}")
    print(f"  Total time:       {total_elapsed:.1f}s")
    print(f"  Avg per site:     {total_elapsed/len(urls):.1f}s")
    print(f"{'='*70}\n")
    
    # Detailed results
    print("  Detailed Results:")
    print(f"  {'-'*68}")
    
    for r in results:
        status_icon = {
            "success": "✅",
            "failed": "❌",
            "timeout": "⏱️",
            "error": "💥",
            "process_error": "💥",
        }.get(r.get("status"), "?")
        
        url = r.get("url", "unknown")
        elapsed = r.get("elapsed", 0)
        status = r.get("status", "unknown")
        
        # Truncate long URLs
        display_url = url if len(url) <= 50 else url[:47] + "..."
        
        print(f"  {status_icon} {display_url:<50s} {elapsed:>5.1f}s  {status}")
    
    print(f"  {'-'*68}\n")
    
    # Show where results are stored
    print(f"  📁 All results stored in: ./results/")
    print(f"     View individual reports in: ./results/{{domain}}/runs/\n")


# ═══════════════════════════════════════════════════════════
# COMMAND LINE INTERFACE
# ═══════════════════════════════════════════════════════════

def main():
    """Main entry point with full argument parsing"""
    parser = argparse.ArgumentParser(
        description="Scan multiple websites in parallel for bot management detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic passive scan of all sites
  python parallel_scan.py
  
  # Active scan (with bypass tests)
  python parallel_scan.py --mode active
  
  # Verbose output
  python parallel_scan.py --verbose
  
  # Active + verbose
  python parallel_scan.py --mode active --verbose
  
  # Limit parallel workers to 3
  python parallel_scan.py --workers 3
  
  # Custom timeout per site (20 minutes)
  python parallel_scan.py --scan-timeout 1200
  
  # Headed mode (visible browser)
  python parallel_scan.py --headed
  
  # Only specific modules
  python parallel_scan.py --modules fingerprint,cookies,events
  
  # JSON output
  python parallel_scan.py --output json
        """
    )
    
    # ── Scan mode ──
    parser.add_argument(
        "--mode",
        choices=["passive", "active"],
        default="passive",
        help="Scan mode: passive (detection only) or active (includes bypass tests). Default: passive"
    )
    
    # ── Verbosity ──
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose output for all scans"
    )
    
    # ── Parallel control ──
    parser.add_argument(
        "--workers", "-w",
        type=int,
        default=None,
        help="Number of parallel workers (default: number of CPU cores)"
    )
    
    parser.add_argument(
        "--scan-timeout",
        type=int,
        default=3600,
        help="Timeout per website scan in seconds (default: 3600 = 10 minutes)"
    )
    
    # ── Browser options ──
    parser.add_argument(
        "--headed",
        action="store_true",
        help="Run browser in headed mode (visible windows)"
    )
    
    parser.add_argument(
        "--skip-browser",
        action="store_true",
        help="Skip browser-based modules (HTTP-only testing)"
    )
    
    # ── Module selection ──
    parser.add_argument(
        "--modules", "-m",
        help="Comma-separated list of modules to run (e.g., fingerprint,cookies,events)"
    )
    
    # ── Output format ──
    parser.add_argument(
        "--output", "-o",
        choices=["console", "json"],
        default="console",
        help="Output format (default: console)"
    )
    
    # ── Timeout ──
    parser.add_argument(
        "--timeout", "-t",
        type=int,
        default=45,
        help="Overall timeout per module in seconds (default: 45)"
    )
    
    # ── URL override ──
    parser.add_argument(
        "--urls",
        help="File with URLs (one per line) - overrides built-in WEBSITES array"
    )
    
    args = parser.parse_args()
    
    # ── Load URLs ──
    if args.urls:
        # Load from file (overrides WEBSITES array)
        urls_file = Path(args.urls)
        if not urls_file.exists():
            print(f"❌ File not found: {args.urls}")
            sys.exit(1)
        
        with open(urls_file) as f:
            urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        
        print(f"📄 Loaded {len(urls)} URLs from {args.urls}")
    else:
        # Use built-in WEBSITES array
        urls = WEBSITES
        print(f"📋 Using built-in WEBSITES array ({len(urls)} sites)")
    
    if not urls:
        print("❌ No URLs to scan")
        sys.exit(1)
    
    # ── Build CLI args dict ──
    cli_args = {
        "mode": args.mode,
        "verbose": args.verbose,
        "headed": args.headed,
        "skip_browser": args.skip_browser,
        "modules": args.modules,
        "output": args.output,
        "timeout": args.timeout,
        "scan_timeout": args.scan_timeout,
    }
    
    # ── Run parallel scan ──
    results = parallel_scan(
        urls=urls,
        cli_args=cli_args,
        max_workers=args.workers,
    )
    
    # ── Exit code ──
    failed_count = sum(1 for r in results if r.get("status") != "success")
    if failed_count > 0:
        print(f"⚠️  {failed_count} scan(s) failed")
        sys.exit(1)
    else:
        print("✅ All scans completed successfully!")
        sys.exit(0)


if __name__ == "__main__":
    main()