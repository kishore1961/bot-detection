"""
Console report output - Updated for severity + bypass assessment
"""


class ConsoleReport:
    """Renders severity assessment results to console"""

    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

    SEVERITY_COLORS = {
        "CRITICAL": "\033[95m\033[1m",
        "HIGH": "\033[91m",
        "MEDIUM": "\033[93m",
        "LOW": "\033[96m",
        "NONE": "\033[2m",
    }

    FINDING_COLORS = {
        "critical": "\033[95m\033[1m",
        "high": "\033[91m",
        "medium": "\033[93m",
        "low": "\033[96m",
        "info": "\033[37m",
    }

    DIFFICULTY_COLORS = {
        "TRIVIAL": "\033[92m",
        "EASY": "\033[96m",
        "MEDIUM": "\033[93m",
        "HARD": "\033[91m",
        "VERY_HARD": "\033[95m",
        "UNBYPASSABLE": "\033[95m\033[1m",
    }

    @classmethod
    def render(cls, results):
        print()
        cls._render_header(results)
        cls._render_overall_severity(results)
        cls._render_layer_table(results)
        cls._render_layer_details(results)
        cls._render_severity_matrix(results)
        cls._render_bypass_estimation(results)

        # Phase 3 bypass results
        if "bypass" in results:
            cls._render_bypass_results(results)

        cls._render_findings(results)
        cls._render_footer(results)

    @classmethod
    def _render_header(cls, results):
        meta = results.get("meta", {})
        mode = meta.get("mode", "passive")
        print(f"{cls.BOLD}{'═'*60}{cls.RESET}")
        print(f"{cls.BOLD}  BOT MANAGEMENT SEVERITY ASSESSMENT{cls.RESET}")
        print(f"{cls.BOLD}{'═'*60}{cls.RESET}")
        print(f"  Target:  {meta.get('url', 'N/A')}")
        print(f"  Mode:    {mode.upper()}")
        print(f"  Time:    {meta.get('elapsed_seconds', 0)}s")
        print(f"{'─'*60}")

    @classmethod
    def _render_overall_severity(cls, results):
        severity = results.get("severity", {})
        summary = severity.get("summary", {})

        overall = summary.get("overall_severity", "NONE")
        score = summary.get("overall_score", 0)
        bypass = summary.get("bypass_difficulty", "TRIVIAL")
        protection = summary.get("protection_level", "NONE")
        weakest = summary.get("weakest_layer", "none")
        strongest = summary.get("strongest_layer", "none")
        weakest_sev = summary.get("weakest_layer_severity", "NONE")
        strongest_sev = summary.get("strongest_layer_severity", "NONE")
        active = summary.get("active_layers", 0)
        total = summary.get("total_layers", 5)

        color = cls.SEVERITY_COLORS.get(overall, cls.WHITE)

        print()
        print(f"  {cls.BOLD}OVERALL SEVERITY:{cls.RESET}")
        print()

        bar_length = 40
        filled = int(score / 100 * bar_length)
        bar = "█" * filled + "░" * (bar_length - filled)
        print(f"    {color}[{bar}] {overall} ({score}/100){cls.RESET}")
        print()
        print(f"    Protection Level:   {color}{protection}{cls.RESET}")
        print(f"    Bypass Difficulty:  {cls.SEVERITY_COLORS.get(bypass, cls.WHITE)}{bypass}{cls.RESET}")
        print(f"    Active Layers:      {active}/{total}")

        if weakest and strongest and weakest != strongest:
            w_color = cls.SEVERITY_COLORS.get(weakest_sev, cls.DIM)
            s_color = cls.SEVERITY_COLORS.get(strongest_sev, cls.DIM)
            print(f"    Weakest Layer:      {w_color}{weakest.replace('_', ' ').title()} ({weakest_sev}){cls.RESET}")
            print(f"    Strongest Layer:    {s_color}{strongest.replace('_', ' ').title()} ({strongest_sev}){cls.RESET}")

        print(f"{'─'*60}")

    @classmethod
    def _render_layer_table(cls, results):
        severity = results.get("severity", {})
        layers = severity.get("layers", {})

        print()
        print(f"  {cls.BOLD}LAYER SEVERITY BREAKDOWN:{cls.RESET}")
        print()
        print(f"    ┌─────────────────────────┬──────────┬────────┬───────────┐")
        print(f"    │ Layer                   │ Severity │ Score  │ Components│")
        print(f"    ├─────────────────────────┼──────────┼────────┼───────────┤")

        for layer_name, layer_data in layers.items():
            name = layer_data.get("name", layer_name)
            sev = layer_data.get("severity", "NONE")
            score = layer_data.get("score", 0)
            active = layer_data.get("active_components", 0)
            total = layer_data.get("total_components", 0)

            color = cls.SEVERITY_COLORS.get(sev, cls.DIM)
            print(f"    │ {name:<23s} │ {color}{sev:<8s}{cls.RESET} │ {score:>4d}/100│ {active}/{total}       │")

        print(f"    └─────────────────────────┴──────────┴────────┴───────────┘")
        print(f"{'─'*60}")

    @classmethod
    def _render_layer_details(cls, results):
        severity = results.get("severity", {})
        layers = severity.get("layers", {})

        print()
        print(f"  {cls.BOLD}LAYER DETAILS:{cls.RESET}")

        for layer_name, layer_data in layers.items():
            name = layer_data.get("name", layer_name)
            sev = layer_data.get("severity", "NONE")
            color = cls.SEVERITY_COLORS.get(sev, cls.DIM)
            components = layer_data.get("components", {})
            combos = layer_data.get("combos_triggered", [])

            print()
            print(f"  {cls.BOLD}▸ {name} ({color}{sev}{cls.RESET}{cls.BOLD}){cls.RESET}")

            for comp_name, comp_data in components.items():
                detected = comp_data.get("detected", False)
                comp_sev = comp_data.get("severity", "NONE")
                detail = comp_data.get("detail", "")
                comp_color = cls.SEVERITY_COLORS.get(comp_sev, cls.DIM)

                if detected:
                    icon = f"{comp_color}■{cls.RESET}"
                    label = comp_name.replace("_", " ").title()
                    print(f"    {icon} {label:<28s} {comp_color}{comp_sev:<8s}{cls.RESET} {cls.DIM}{detail}{cls.RESET}")
                else:
                    icon = f"{cls.DIM}□{cls.RESET}"
                    label = comp_name.replace("_", " ").title()
                    print(f"    {icon} {label:<28s} {cls.DIM}not detected{cls.RESET}")

            if combos:
                for combo in combos:
                    print(f"    {cls.MAGENTA}⚡ {combo['description']}{cls.RESET}")

        print(f"{'─'*60}")

    @classmethod
    def _render_severity_matrix(cls, results):
        severity = results.get("severity", {})
        matrix = severity.get("severity_matrix", {})
        if not matrix:
            return

        print()
        print(f"  {cls.BOLD}SEVERITY MATRIX:{cls.RESET}")
        print()

        for key in ["detection_depth", "sophistication", "response_effectiveness"]:
            value = matrix.get(key, "NONE")
            detail = matrix.get(f"{key}_detail", "")
            color = cls.SEVERITY_COLORS.get(value, cls.DIM)
            label = key.replace("_", " ").title()
            print(f"    {label:<30s} {color}{value:<10s}{cls.RESET} {cls.DIM}{detail}{cls.RESET}")

        print(f"{'─'*60}")

    @classmethod
    def _render_bypass_estimation(cls, results):
        severity = results.get("severity", {})
        bypass = severity.get("bypass_estimation", {})
        if not bypass:
            return

        difficulty = bypass.get("difficulty", "TRIVIAL")
        description = bypass.get("description", "")
        tools = bypass.get("tools_needed", [])
        reasoning = bypass.get("reasoning", [])

        color = cls.SEVERITY_COLORS.get(difficulty, cls.DIM)

        print()
        print(f"  {cls.BOLD}BYPASS DIFFICULTY ESTIMATION (Phase 2):{cls.RESET}")
        print()
        print(f"    Difficulty: {color}{difficulty}{cls.RESET}")
        print(f"    {cls.DIM}{description}{cls.RESET}")

        if tools:
            print(f"    Tools needed: {cls.DIM}{', '.join(tools)}{cls.RESET}")

        if reasoning:
            print()
            for reason in reasoning:
                print(f"    {cls.DIM}• {reason}{cls.RESET}")

        print(f"{'─'*60}")

    @classmethod
    def _render_bypass_results(cls, results):
        """Render Phase 3 actual bypass test results"""
        bypass = results.get("bypass", {})
        if not bypass:
            return

        summary = bypass.get("summary", {})
        modules = bypass.get("modules", [])

        print()
        print(f"  {cls.BOLD}BYPASS TEST RESULTS (Phase 3 — PROVEN):{cls.RESET}")
        print()
        print(f"    Total tests:       {summary.get('total_tests', 0)}")
        print(f"    Passed:            {cls.GREEN}{summary.get('passed', 0)}{cls.RESET}")
        print(f"    Blocked:           {cls.RED}{summary.get('blocked', 0)}{cls.RESET}")
        print(f"    Errors:            {cls.YELLOW}{summary.get('errors', 0)}{cls.RESET}")

        overall_diff = summary.get("overall_difficulty", "N/A")
        diff_color = cls.DIFFICULTY_COLORS.get(overall_diff, cls.DIM)
        print(f"    Overall difficulty: {diff_color}{overall_diff}{cls.RESET}")
        print()

        for mod in modules:
            mod_name = mod.get("module_name", "Unknown")
            description = mod.get("description", "")
            minimum = mod.get("minimum_bypass", "N/A")
            difficulty = mod.get("difficulty", "N/A")
            mod_summary = mod.get("summary", "")
            error = mod.get("error")

            diff_color = cls.DIFFICULTY_COLORS.get(difficulty, cls.DIM)

            print(f"    ┌── {cls.BOLD}{mod_name}{cls.RESET}")

            if error:
                print(f"    │   {cls.RED}ERROR: {error}{cls.RESET}")
                print(f"    └──")
                print()
                continue

            print(f"    │   {cls.DIM}{description}{cls.RESET}")
            print(f"    │")

            for test in mod.get("tests", []):
                technique = test.get("technique", "?")
                verdict = test.get("verdict", "?")
                status = test.get("status_code", "")
                blocked_reason = test.get("blocked_reason", "")
                duration = test.get("duration_ms", 0)

                if verdict == "PASSED":
                    icon = f"{cls.GREEN}✓{cls.RESET}"
                    label = f"{cls.GREEN}{verdict}{cls.RESET}"
                elif verdict == "BLOCKED":
                    icon = f"{cls.RED}✗{cls.RESET}"
                    label = f"{cls.RED}{verdict}{cls.RESET}"
                elif verdict == "ERROR":
                    icon = f"{cls.YELLOW}?{cls.RESET}"
                    label = f"{cls.YELLOW}{verdict}{cls.RESET}"
                else:
                    icon = f"{cls.DIM}○{cls.RESET}"
                    label = f"{cls.DIM}{verdict}{cls.RESET}"

                is_minimum = (technique == minimum)
                marker = f" {cls.CYAN}← minimum bypass{cls.RESET}" if is_minimum else ""

                status_str = f" [{status}]" if status else ""
                time_str = f" ({duration:.0f}ms)" if duration else ""

                print(f"    │   {icon} {technique:<42s} {label}{status_str}{time_str}{marker}")

                if blocked_reason and verdict == "BLOCKED":
                    print(f"    │     {cls.DIM}└── {blocked_reason}{cls.RESET}")

            print(f"    │")
            print(f"    │   Minimum:   {cls.CYAN}{minimum}{cls.RESET}")
            print(f"    │   Difficulty: {diff_color}{difficulty}{cls.RESET}")
            if mod_summary:
                print(f"    │   {cls.DIM}{mod_summary}{cls.RESET}")
            print(f"    └──")
            print()

        print(f"{'─'*60}")

    @classmethod
    def _render_findings(cls, results):
        detection = results.get("detection", {})
        findings = detection.get("all_findings", [])
        if not findings:
            return

        top_findings = findings[:15]

        print()
        print(f"  {cls.BOLD}KEY FINDINGS ({len(findings)} total):{cls.RESET}")
        print()

        for finding in top_findings:
            sev = finding.get("severity", "info")
            color = cls.FINDING_COLORS.get(sev, cls.WHITE)
            module = finding.get("module", "")
            desc = finding.get("description", "")
            print(f"    {color}[{sev.upper():>8s}]{cls.RESET} {cls.DIM}({module}){cls.RESET} {desc}")

        if len(findings) > 15:
            print(f"    {cls.DIM}... and {len(findings) - 15} more{cls.RESET}")

        print(f"{'─'*60}")

    @classmethod
    def _render_footer(cls, results):
        severity = results.get("severity", {})
        summary = severity.get("summary", {})
        overall = summary.get("overall_severity", "NONE")
        color = cls.SEVERITY_COLORS.get(overall, cls.GREEN)
        mode = results.get("meta", {}).get("mode", "passive")

        print()
        if overall in ("CRITICAL", "HIGH"):
            print(f"  {color}⚠ Strong bot management protection detected.{cls.RESET}")
        elif overall in ("MEDIUM",):
            print(f"  {color}⚡ Moderate bot management protection detected.{cls.RESET}")
        elif overall in ("LOW",):
            print(f"  {color}⚡ Basic bot management protection detected.{cls.RESET}")
        else:
            print(f"  {cls.GREEN}✓ No significant bot management protection detected.{cls.RESET}")

        # Show bypass summary if available
        bypass = results.get("bypass", {})
        if bypass:
            bp_summary = bypass.get("summary", {})
            overall_diff = bp_summary.get("overall_difficulty", "N/A")
            diff_color = cls.DIFFICULTY_COLORS.get(overall_diff, cls.DIM)
            print(f"  {diff_color}🔓 Proven bypass difficulty: {overall_diff}{cls.RESET}")

        if mode == "passive":
            print(f"  {cls.DIM}Tip: Use --mode active for bypass testing{cls.RESET}")

        print()
        print(f"{cls.BOLD}{'═'*60}{cls.RESET}")
        print()