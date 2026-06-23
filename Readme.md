botmgmt-detect/
│
├── cli.py
│   └── Entry point
│       Parses command-line arguments
│       Creates Orchestrator
│       Handles output (console/JSON/file)
│
├── orchestrator.py
│   └── Brain of the system
│       Manages execution order
│       Launches browser
│       Passes data between modules
│       Coordinates Phase 1 (HTTP) and Phase 2 (Browser)
│
├── browser.py
│   └── Browser lifecycle management
│       Launches Playwright Chromium
│       Injects hooks at context level
│       Captures network requests/responses
│       Captures console messages
│       Captures navigation events (challenge pages)
│       Fetches external script content
│       Anti-detection measures (bypass_csp, webdriver removal)
│
├── modules/
│   ├── base.py
│   │   └── Abstract base class for all modules
│   │       Defines interface: run(), add_finding(), _build_result()
│   │       All modules inherit from this
│   │
│   ├── response_diff.py
│   │   └── Sends same request from 5-6 different client identities
│   │       Compares responses to detect client discrimination
│   │
│   ├── js_behavior.py
│   │   └── Analyzes ALL JavaScript (inline + external)
│   │       Checks obfuscation, fingerprinting keywords,
│   │       data collection patterns, bot detection code
│   │
│   ├── cookie_behavior.py
│   │   └── Detects JS-generated cookies, entropy analysis,
│   │       cookie regeneration, cookie-gated access
│   │
│   ├── fingerprint_detect.py
│   │   └── Multi-method fingerprint detection
│   │       Hooks → Console logs → Script analysis → Navigator access
│   │       Detects canvas, WebGL, audio, font fingerprinting
│   │
│   ├── event_listener.py
│   │   └── Multi-method behavioral monitoring detection
│   │       Hooks → DOM handlers → Script analysis → Console logs
│   │       Detects mouse, keyboard, touch, visibility monitoring
│   │
│   ├── network_analysis.py
│   │   └── Analyzes outgoing network requests
│   │       Suspicious POSTs, third-party data sending,
│   │       collector endpoints, WebSocket connections
│   │
│   ├── challenge_detect.py
│   │   └── Detects CAPTCHAs, JS challenges, proof-of-work,
│   │       hidden iframes, interstitial pages
│   │
│   └── tls_sensitivity.py
│       └── Tests response differences across TLS fingerprints
│           Python vs Chrome vs Firefox vs Safari TLS
│
├── hooks/
│   ├── navigator_hooks.js
│   │   └── Monitors navigator.* and screen.* property access
│   │       30+ properties monitored with caller tracking
│   │
│   ├── api_hooks.js
│   │   └── Monitors Canvas, WebGL, Audio, Font, Storage,
│   │       Timing API calls with caller tracking
│   │
│   └── event_hooks.js
│       └── Monitors addEventListener, MutationObserver,
│           IntersectionObserver, setInterval, setTimeout
│
├── analysis/
│   ├── entropy.py
│   │   └── Shannon entropy calculation
│   │       Used for cookie analysis and POST body analysis
│   │
│   ├── obfuscation.py
│   │   └── JavaScript obfuscation detection
│   │       11 different obfuscation technique detectors
│   │
│   ├── diff.py
│   │   └── Response comparison logic
│   │       Compare status, content, cookies between responses
│   │
│   └── scoring.py
│       └── Final scoring engine
│           Weighted averages, correlation bonuses,
│           classification, capability detection
│
├── report/
│   ├── console.py
│   │   └── Pretty terminal output with colors,
│   │       score bars, capability matrix
│   │
│   └── json_report.py
│       └── JSON output for programmatic use
│
└── utils/
    ├── http_client.py
    │   └── Multiple HTTP client implementations
    │       Raw Python, curl_cffi (Chrome/Firefox/Safari TLS),
    │       minimal headers, bot UA, no UA
    │
    └── helpers.py
        └── URL parsing, content hashing, string utilities