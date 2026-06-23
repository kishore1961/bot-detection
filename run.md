# Install dependencies
pip install playwright requests curl_cffi
playwright install chromium

# Basic scan (all modules, console output)
python cli.py https://example.com

# Verbose mode (see what each module is doing)
python cli.py https://example.com --verbose

# JSON output
python cli.py https://example.com --output json

# Save report to file
python cli.py https://example.com --output json --outfile report.json

# Run specific modules only
python cli.py https://example.com --modules fingerprint,events,cookies

# Run with visible browser (debugging)
python cli.py https://example.com --headed --verbose

# HTTP-only tests (no browser, fast)
python cli.py https://example.com --skip-browser

# Custom timeout
python cli.py https://example.com --timeout 60


GOAL                          | COMMAND
------------------------------|----------------------------------------
Quick overview                | python run.py --passive --timeout 300
Production daily              | python run.py --passive --timeout 600
Weekly deep scan              | python run.py --active --timeout 1800
Debug issues                  | python run.py --verbose --active
Overnight complete            | nohup python run.py --active > scan.log 2>&1 &
Background with time limit    | nohup python run.py -p -t 600 > scan.log 2>&1 &
Retry failures                | python retry.py timeout_sites_*.txt
Watch progress                | python run.py -v -p -t 600 | tee scan.log
Test one site                 | # Edit URLS to 1 site, python run.py -v -a
Compare before/after          | python run.py -p > before.log; # (changes); python run.py -p > after.log



python run.py

    Scans all sites completely
    May take hours
    Full bypass testing


python run.py --passive
python run.py -p


    Detection only
    Faster than active
    No bypass tests


Active mode (explicit)
python run.py --active
python run.py -a


    Same as default
    Full testing



. 10 minute timeout
python run.py --timeout 600
python run.py -t 600


    Stops each site after 10 minutes


python run.py --verbose
python run.py -v

Shows detailed logs


python run.py --verbose --passive
python run.py -v -p

    verbose