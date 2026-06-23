#!/usr/bin/env python3
"""
Batch runner — Scan multiple websites sequentially.
Results auto-saved to results/{domain}/ folder.

Features:
- Optional timeout (default: NO timeout, complete scan)
- When timeout is set: Hard enforcement with cleanup
- Separate tracking for timed-out sites
- IST (Indian Standard Time) displayed before each scan

Usage:
    python run.py                       # No timeout, complete scans
    python run.py --timeout 600         # 10 min timeout per site
    python run.py --mode active         # Active mode, no timeout
    python run.py --timeout 1800 -a     # Active with 30 min timeout
"""

import asyncio
import sys
import time
import signal
from datetime import datetime, timezone, timedelta
from orchestrator import Orchestrator


# ══════════════════════════════════════════════════════════════
# IST TIMEZONE HELPER
# ══════════════════════════════════════════════════════════════
IST = timezone(timedelta(hours=5, minutes=30))


def get_ist_now():
    """Get current time in IST"""
    return datetime.now(IST)


def get_ist_str():
    """Get formatted IST string"""
    return get_ist_now().strftime('%Y-%m-%d %I:%M:%S %p IST')


# ══════════════════════════════════════════════════════════════
# YOUR URLS — EDIT THIS LIST
# ══════════════════════════════════════════════════════════════
URLS = [
    # E-commerce
    'https://amazon.com', 'https://ebay.com', 'https://etsy.com',
    'https://shopify.com', 'https://walmart.com', 'https://target.com',
    'https://bestbuy.com', 'https://alibaba.com', 'https://aliexpress.com',
    'https://wish.com', 'https://zalando.com', 'https://asos.com',
    'https://wayfair.com', 'https://overstock.com', 'https://newegg.com',
    
    # News & Media
    'https://cnn.com', 'https://bbc.com', 'https://nytimes.com',
    'https://theguardian.com', 'https://reuters.com', 'https://bloomberg.com',
    'https://wsj.com', 'https://forbes.com', 'https://techcrunch.com',
    'https://theverge.com', 'https://wired.com', 'https://arstechnica.com',
    'https://engadget.com', 'https://mashable.com', 'https://cnet.com',
    
    # Streaming & Entertainment
    'https://netflix.com', 'https://youtube.com', 'https://spotify.com',
    'https://twitch.tv', 'https://hulu.com', 'https://disneyplus.com',
    'https://soundcloud.com', 'https://vimeo.com', 'https://dailymotion.com',
    'https://pandora.com',

    # Tech & Social Media
    'https://stackoverflow.com', 'https://reddit.com',
    'https://twitter.com', 'https://facebook.com', 'https://instagram.com',
    'https://linkedin.com', 'https://discord.com', 'https://telegram.org',
    'https://medium.com', 'https://dev.to', 'https://hashnode.com',
    'https://producthunt.com', 'https://news.ycombinator.com', 'https://slashdot.org',

    # Cloud & Dev Tools
    'https://aws.amazon.com', 'https://cloud.google.com', 'https://azure.microsoft.com',
    'https://heroku.com', 'https://digitalocean.com', 'https://vercel.com',
    'https://netlify.com', 'https://cloudflare.com', 'https://docker.com',
    'https://kubernetes.io', 'https://gitlab.com', 'https://bitbucket.org',
    'https://npmjs.com', 'https://pypi.org', 'https://packagist.org',
    
    # Education & Learning
    'https://coursera.org', 'https://udemy.com', 'https://edx.org',
    'https://khanacademy.org', 'https://codecademy.com', 'https://freecodecamp.org',
    'https://pluralsight.com', 'https://udacity.com', 'https://skillshare.com',
    'https://brilliant.org',
    
    # Finance & Crypto
    'https://paypal.com', 'https://stripe.com', 'https://coinbase.com',
    'https://binance.com', 'https://kraken.com', 'https://robinhood.com',
    'https://schwab.com', 'https://fidelity.com', 'https://square.com',
    'https://venmo.com',
    
    # Travel & Booking
    'https://booking.com', 'https://airbnb.com', 'https://expedia.com',
    'https://tripadvisor.com', 'https://hotels.com', 'https://kayak.com',
    'https://skyscanner.com', 'https://priceline.com', 'https://agoda.com',
    'https://vrbo.com',

    # Dummy/Test
    "http://testfire.net/", "https://www.deepalgorithms.io/"
]


# ══════════════════════════════════════════════════════════════
# TIMEOUT HANDLER (OPTIONAL - ONLY WHEN TIMEOUT IS SET)
# ══════════════════════════════════════════════════════════════

class TimeoutException(Exception):
    """Custom exception for timeouts"""
    pass


def timeout_handler(signum, frame):
    """Signal handler for timeout"""
    raise TimeoutException("Timeout exceeded")


def run_scan_with_optional_timeout(url, mode, verbose, timeout_seconds=None):
    """
    Run scan with OPTIONAL timeout
    """
    
    # ── CASE 1: NO TIMEOUT (default) ──
    if timeout_seconds is None:
        orchestrator = Orchestrator(
            url=url,
            verbose=verbose,
            timeout=45,
            headed=False,
            selected_modules=None,
            skip_browser=False,
            output_format="console",
            mode=mode,
            no_store=False,
        )
        return asyncio.run(orchestrator.run())
    
    # ── CASE 2: WITH TIMEOUT ──
    else:
        old_handler = signal.signal(signal.SIGALRM, timeout_handler)
        signal.alarm(timeout_seconds)
        
        try:
            orchestrator = Orchestrator(
                url=url,
                verbose=verbose,
                timeout=45,
                headed=False,
                selected_modules=None,
                skip_browser=False,
                output_format="console",
                mode=mode,
                no_store=False,
            )
            
            result = asyncio.run(orchestrator.run())
            signal.alarm(0)
            return result
            
        except TimeoutException:
            signal.alarm(0)
            raise
            
        finally:
            signal.signal(signal.SIGALRM, old_handler)
            signal.alarm(0)


# ══════════════════════════════════════════════════════════════
# MAIN RUNNER
# ══════════════════════════════════════════════════════════════

def main():
    # ── Parse command line arguments ──
    mode = "active"
    verbose = False
    timeout_per_site = None
    save_timeout_list = True

    for i, arg in enumerate(sys.argv[1:]):
        if arg in ("--passive", "-p"):
            mode = "passive"
        elif arg in ("--active", "-a"):
            mode = "active"
        elif arg in ("--verbose", "-v"):
            verbose = True
        elif arg in ("--timeout", "-t"):
            if i + 2 < len(sys.argv):
                try:
                    timeout_per_site = int(sys.argv[i + 2])
                except ValueError:
                    print(f"  ⚠️  Invalid timeout value: {sys.argv[i + 2]}")
        elif arg in ("--help", "-h"):
            print("""
Usage: python run.py [OPTIONS]

Options:
    --active, -a        Run in active mode with bypass testing (default)
    --passive, -p       Run in passive mode (detection + severity only)
    --verbose, -v       Enable verbose output
    --timeout, -t SEC   Timeout per website in seconds (default: NO timeout)
    --help, -h          Show this help

Examples:
    python run.py                           # Active mode, NO timeout
    python run.py --passive                 # Passive mode, NO timeout
    python run.py --timeout 600             # 10 minute timeout per site
    python run.py --timeout 1800 --active   # Active with 30 min timeout
    python run.py --verbose                 # Verbose, no timeout

All timestamps shown in IST (Indian Standard Time, UTC+5:30).
            """)
            return

    # ── Filter out commented URLs ──
    urls = [u for u in URLS if u and not u.startswith("#")]

    if not urls:
        print("\n  ❌ No URLs configured. Edit the URLS list in run.py\n")
        return

    # ── Print banner with IST ──
    print()
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║  BATCH BOT MANAGEMENT ASSESSMENT                            ║")
    print(f"║  Sites:   {len(urls):<51}║")
    print(f"║  Mode:    {mode.upper():<51}║")
    
    if timeout_per_site:
        timeout_display = f"{timeout_per_site}s ({timeout_per_site//60} minutes)"
        print(f"║  Timeout: {timeout_display:<51}║")
    else:
        print(f"║  Timeout: NO TIMEOUT (complete scans){'':>23}║")
    
    print(f"║  Started: {get_ist_str():<51}║")
    print("╚══════════════════════════════════════════════════════════════╝")
    print()

    if mode == "active":
        print("  ⚠  ACTIVE MODE: Bypass testing enabled for all sites.")
        print("  ⚠  Ensure you have authorization for all listed sites.")
        print()
    
    if timeout_per_site:
        print(f"  ⏱️  TIMEOUT ENABLED: Each site will be stopped after {timeout_per_site}s")
    else:
        print(f"  ♾️  NO TIMEOUT: Sites will run until completion (may take hours)")
    print()

    # ══════════════════════════════════════════════════════════════
    # RESULT TRACKING ARRAYS
    # ══════════════════════════════════════════════════════════════
    results_success = []
    results_timeout = []
    results_error = []
    results_interrupted = []

    total_start = time.time()

    # ── Run each site sequentially ──
    for i, url in enumerate(urls, 1):
        # ┌─────────────────────────────────────────────────┐
        # │  🕐 IST TIMESTAMP BEFORE EACH URL               │
        # └─────────────────────────────────────────────────┘
        ist_now = get_ist_now()
        ist_time_str = ist_now.strftime('%I:%M:%S %p')
        ist_date_str = ist_now.strftime('%d-%b-%Y')

        print()
        print(f"{'━'*70}")
        print(f"  [{i}/{len(urls)}] {url}")
        print(f"  🕐 Started at: {ist_time_str} IST ({ist_date_str})")
        
        if timeout_per_site:
            # Calculate expected end time if timeout hits
            expected_end = ist_now + timedelta(seconds=timeout_per_site)
            print(f"  ⏱️  Timeout limit: {timeout_per_site}s ({timeout_per_site//60}m) — will stop by {expected_end.strftime('%I:%M:%S %p')} IST")
        else:
            print(f"  ♾️  No timeout - will run to completion")
        
        print(f"{'━'*70}")

        site_start = time.time()

        try:
            result = run_scan_with_optional_timeout(
                url, 
                mode, 
                verbose, 
                timeout_seconds=timeout_per_site
            )

            elapsed = time.time() - site_start
            end_ist = get_ist_str()
            severity = result.get("severity", {}).get("summary", {})
            detection = result.get("detection", {})
            bypass = result.get("bypass", {})

            summary = {
                "url": url,
                "status": "success",
                "elapsed": round(elapsed, 1),
                "started_ist": ist_now.strftime('%I:%M:%S %p IST'),
                "finished_ist": end_ist,
                "severity": severity.get("overall_severity", "NONE"),
                "score": severity.get("overall_score", 0),
                "protection": severity.get("protection_level", "NONE"),
                "detection_score": detection.get("final_score", 0),
                "classification": detection.get("classification", "NONE"),
            }

            if bypass:
                summary["bypass_difficulty"] = bypass.get("summary", {}).get("overall_difficulty", "N/A")
                summary["bypass_passed"] = bypass.get("summary", {}).get("passed", 0)
                summary["bypass_blocked"] = bypass.get("summary", {}).get("blocked", 0)

            results_success.append(summary)
            print(f"\n  ✅ Completed in {elapsed:.1f}s (finished at {get_ist_now().strftime('%I:%M:%S %p')} IST)")

        except TimeoutException as e:
            elapsed = time.time() - site_start
            print(f"\n  ⏱️  TIMEOUT at {get_ist_now().strftime('%I:%M:%S %p')} IST: {url} exceeded {timeout_per_site}s limit")
            print(f"  ⚠️  Scan was forcefully stopped")
            results_timeout.append({
                "url": url,
                "status": "timeout",
                "elapsed": round(elapsed, 1),
                "timeout_limit": timeout_per_site,
                "started_ist": ist_now.strftime('%I:%M:%S %p IST'),
                "stopped_ist": get_ist_str(),
                "reason": "Hard timeout enforced",
            })

        except KeyboardInterrupt:
            elapsed = time.time() - site_start
            print(f"\n  ⚠️  INTERRUPTED by user at {get_ist_now().strftime('%I:%M:%S %p')} IST — site {i}/{len(urls)}")
            results_interrupted.append({
                "url": url,
                "status": "interrupted",
                "elapsed": round(elapsed, 1),
                "interrupted_ist": get_ist_str(),
            })
            break

        except Exception as e:
            elapsed = time.time() - site_start
            print(f"\n  ❌ ERROR at {get_ist_now().strftime('%I:%M:%S %p')} IST scanning {url}: {e}")
            if verbose:
                import traceback
                traceback.print_exc()
            results_error.append({
                "url": url,
                "status": "error",
                "error": str(e),
                "elapsed": round(elapsed, 1),
                "error_ist": get_ist_str(),
            })

    # ══════════════════════════════════════════════════════════════
    # FINAL SUMMARY
    # ══════════════════════════════════════════════════════════════
    total_time = time.time() - total_start
    total_scanned = len(results_success) + len(results_timeout) + len(results_error) + len(results_interrupted)

    print()
    print()
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║  BATCH SCAN COMPLETE                                        ║")
    print("╚══════════════════════════════════════════════════════════════╝")
    print()
    print(f"  Finished at:       {get_ist_str()}")
    print(f"  Total time:        {total_time:.1f}s ({total_time/60:.1f} minutes)")
    print(f"  Sites processed:   {total_scanned}/{len(urls)}")
    print(f"  ✅ Successful:      {len(results_success)}")
    print(f"  ⏱️  Timed out:       {len(results_timeout)}")
    print(f"  ❌ Errors:          {len(results_error)}")
    print(f"  ⚠️  Interrupted:     {len(results_interrupted)}")
    print()

    # ── Success table ──
    if results_success:
        print(f"{'─'*85}")
        print("  ✅ SUCCESSFUL SCANS")
        print(f"{'─'*85}")
        
        if mode == "active":
            print(f"  {'Site':<30s} │ {'Started IST':<14s} │ {'Severity':<10s} │ {'Score':>5s} │ {'Bypass':>10s} │ {'Time':>6s}")
            print(f"  {'─'*30}─┼─{'─'*14}─┼─{'─'*10}─┼─{'─'*5}─┼─{'─'*10}─┼─{'─'*6}")
        else:
            print(f"  {'Site':<30s} │ {'Started IST':<14s} │ {'Severity':<10s} │ {'Score':>5s} │ {'Protection':<12s} │ {'Time':>6s}")
            print(f"  {'─'*30}─┼─{'─'*14}─┼─{'─'*10}─┼─{'─'*5}─┼─{'─'*12}─┼─{'─'*6}")

        for r in results_success:
            domain = r["url"].replace("https://", "").replace("http://", "").rstrip("/")
            if domain.startswith("www."):
                domain = domain[4:]
            domain = domain[:30]

            sev = r.get("severity", "N/A")
            score = r.get("score", 0)
            elapsed = r.get("elapsed", 0)
            started = r.get("started_ist", "N/A").replace(" IST", "")

            if mode == "active":
                bypass = r.get("bypass_difficulty", "N/A")
                print(f"  {domain:<30s} │ {started:<14s} │ {sev:<10s} │ {score:>5} │ {bypass:>10s} │ {elapsed:>5.1f}s")
            else:
                protection = r.get("protection", "N/A")
                print(f"  {domain:<30s} │ {started:<14s} │ {sev:<10s} │ {score:>5} │ {protection:<12s} │ {elapsed:>5.1f}s")
        print()

    # ── Timeout table ──
    if results_timeout:
        print(f"{'─'*70}")
        if timeout_per_site:
            print(f"  ⏱️  TIMED OUT SCANS (Exceeded {timeout_per_site//60} minutes)")
        else:
            print(f"  ⏱️  TIMED OUT SCANS")
        print(f"{'─'*70}")
        print(f"  {'Site':<35s} │ {'Started IST':<14s} │ {'Stopped IST':<14s} │ {'Elapsed':>8s}")
        print(f"  {'─'*35}─┼─{'─'*14}─┼─{'─'*14}─┼─{'─'*8}")
        
        for r in results_timeout:
            domain = r["url"].replace("https://", "").replace("http://", "").rstrip("/")
            if domain.startswith("www."):
                domain = domain[4:]
            domain = domain[:35]
            elapsed = r.get("elapsed", 0)
            started = r.get("started_ist", "N/A").replace(" IST", "")
            stopped = r.get("stopped_ist", "N/A").replace(" IST", "").split(" ")[-2] if "IST" in r.get("stopped_ist", "") else "N/A"
            print(f"  {domain:<35s} │ {started:<14s} │ {stopped:<14s} │ {elapsed:>7.1f}s")
        
        print()
        print("  💡 Options for timed-out sites:")
        if timeout_per_site:
            print(f"     - Increase timeout: --timeout {timeout_per_site * 2}")
        print("     - Remove timeout: Run without --timeout flag")
        print("     - Run individually: python cli.py <url> --verbose")
        print()

    # ── Error table ──
    if results_error:
        print(f"{'─'*70}")
        print("  ❌ FAILED SCANS")
        print(f"{'─'*70}")
        
        for r in results_error:
            domain = r["url"].replace("https://", "").replace("http://", "").rstrip("/")
            if domain.startswith("www."):
                domain = domain[4:]
            error = r.get("error", "unknown error")
            error_time = r.get("error_ist", "N/A")
            print(f"  {domain}  (at {error_time})")
            print(f"     └─ {error[:60]}")
        print()

    # ── Interrupted table ──
    if results_interrupted:
        print(f"{'─'*70}")
        print("  ⚠️  INTERRUPTED SCANS")
        print(f"{'─'*70}")
        
        for r in results_interrupted:
            domain = r["url"].replace("https://", "").replace("http://", "").rstrip("/")
            interrupted_time = r.get("interrupted_ist", "N/A")
            print(f"  {domain}  (at {interrupted_time})")
        print()

    # ── Save timeout list to file ──
    if results_timeout and save_timeout_list:
        timeout_file = f"timeout_sites_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(timeout_file, 'w') as f:
            f.write("# Sites that exceeded timeout during batch scan\n")
            f.write(f"# Scan date (IST): {get_ist_str()}\n")
            if timeout_per_site:
                f.write(f"# Timeout limit: {timeout_per_site}s\n")
            f.write(f"# Mode: {mode}\n\n")
            
            for r in results_timeout:
                f.write(f"{r['url']}  # Started: {r.get('started_ist', 'N/A')}, Stopped: {r.get('stopped_ist', 'N/A')}\n")
        
        print(f"  📝 Timed-out sites saved to: {timeout_file}")
        print()

    # ── Save error list to file ──
    if results_error:
        error_file = f"error_sites_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(error_file, 'w') as f:
            f.write("# Sites that failed during batch scan\n")
            f.write(f"# Scan date (IST): {get_ist_str()}\n\n")
            
            for r in results_error:
                f.write(f"{r['url']}\n")
                f.write(f"  Error: {r.get('error', 'unknown')}\n")
                f.write(f"  Time (IST): {r.get('error_ist', 'N/A')}\n\n")
        
        print(f"  📝 Failed sites saved to: {error_file}")
        print()

    # ── Final messages ──
    print(f"{'─'*70}")
    print("  📁 All results saved to: results/")
    print("  📊 View index:           cat results/_index.json")
    print("  🔍 View site report:     cat results/<domain>/latest.json")
    
    if results_timeout:
        print(f"  🔄 Retry timed-out:      python retry.py {timeout_file}")
    
    print(f"{'─'*70}")
    print()


if __name__ == "__main__":
    main()