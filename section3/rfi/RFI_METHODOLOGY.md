# RFI Testing Methodology

## Professional Pentesting Approach - 6 Phases

Based on Bug Bounty Bootcamp principles and professional pentesting standards.

---

## PHASE 1 — IDENTIFYING RFI MANUALLY

**Objective:** Locate file-handling input points without sending suspicious traffic.

### Methodology

1. **Locate file-handling input points**
   - Look for parameters: `page=`, `file=`, `include=`, `template=`, `view=`, `component=`
   - URL paths ending in `.php`, `.jsp`, `.twig`, `.html`, etc.
   - API endpoints that return HTML snippets

2. **Manual approach**
   - Walk the application and log every request
   - Use Repeater-style iterative requests
   - **No automated scanners**

3. **Change inputs using only valid, safe values**
   - Request existing pages/templates (e.g., `?page=help`, `?page=about`)
   - Change extensions (e.g., `.html` → `.txt`)
   - Request intentionally nonexistent but plausible filenames (e.g., `?page=doesnotexist`)

4. **Look for server-side path characteristics**
   - Exception messages containing `/var/www/…` or `C:\inetpub\…`
   - Errors referencing "include", "require", "template"
   - Different latency depending on filename (filesystem lookup timing)
   - Responses changing size depending on file existence

**At this stage: Zero suspicious payloads sent.**

---

## PHASE 2 — STEALTHY VALIDATION (No Attack Traffic)

**Objective:** Verify parameter influences backend file access without harmful content.

### Methodology

1. **Benign path deviation tests**
   - `?page=../help` (if app already uses `../` internally)
   - Trailing slashes: `template/`
   - Case changes: `HOME`, `Home`, `home`
   - Watch for: New errors, warning messages, different rendering

2. **Null / empty / whitespace values**
   - `?page=`
   - `?page=%20` (URL-encoded space)
   - `?page=+` (plus sign)
   - Frequently reveal sanitization bypasses

3. **Encoding / normalization checks**
   - URL encoded
   - Double-encoded
   - Unicode homoglyphs
   - Observe path normalization, not break anything

4. **Timing and error fingerprinting**
   - Infer file existence
   - Detect remote fetch attempts
   - Identify template resolution steps
   - Timing-based inference (similar to blind SQLi/XXE)

**No payloads, only safe observation.**

---

## PHASE 3 — CONTROLLED, SAFE EXPLOIT VALIDATION

**Objective:** Confirm RFI behavior safely using controlled external server.

### Methodology

1. **Use controlled server hosting harmless text file**
   - File contains: `This is a harmless test file for security validation.`
   - Request: `?page=http://yourserver/test.txt`
   - Check ONLY for:
     - Whether server logs incoming request from target
     - Whether include appears in rendered output
     - Whether timing changes
   - **Entirely safe — no executable content**

2. **Confirm the type of inclusion**
   - Determine whether target:
     - Prints the content
     - Parses it as a template
     - Escapes the content
     - Executes expressions (rare, but possible)

3. **Validate execution behavior using harmless expressions**
   - Insert non-executable placeholders
   - Insert numbers or math for logic-evaluation detection (safe)
   - Observe whether output changes, errors, or evaluates
   - **NOT executing commands, only determining interpreter behavior**

---

## PHASE 4 — RFI → RCE → SHELL (High-Level Professional Path)

**Objective:** Conceptual analysis of exploitation chain without actual exploitation.

### Methodology

1. **The inclusion behaves like code execution**
   - If harmless expressions are evaluated:
     - RFI → Template Execution
     - RFI → Code Interpreter Execution

2. **Identify interpreter family**
   - Based on: Syntax errors, error strings, rendering patterns, extension requirements
   - Helps determine: PHP includes, Jinja2/Twig, JSP, Ruby ERB

3. **Determine execution boundaries**
   - Test: Echo functionality (safe), arithmetic evaluation (safe), string concatenation (safe)
   - Goal: Understand capability, not run commands

4. **Assess feasibility of system access**
   - Purely conceptual (described in RCE escalation sections)
   - Controlled RFI → RCE → shell chain exists when:
     - Engine interprets arbitrary logic
     - Engine exposes filesystem access
     - Engine exposes process execution APIs
   - In hardened environments, these are usually blocked:
     - SELinux/AppArmor
     - Chroot jails
     - Docker isolation
     - Template sandboxing
   - **Analyze feasibility, not execute**

---

## PHASE 5 — MANUAL SOURCE CODE REVIEW (No Tools)

**Objective:** Identify RFI indicators in source code through manual review.

### Methodology

1. **Direct use of user input in file paths**
   - Look for: `include($_GET['page'])`, `readFile(request.getParameter("file"))`, `loader.render(user_input)`, `fs.open(path + userInput)`

2. **Dangerous functions**
   - File open/read/include calls
   - Template renderers that accept raw input
   - "Eval-like" functions
   - Dynamic import/require statements

3. **Missing validation**
   - Check whether code:
     - Validates the filename
     - Enforces extension
     - Resolves canonical path
     - Enforces a base directory
     - Uses whitelists

4. **Framework misconfigurations**
   - PHP: `allow_url_fopen = On`
   - Python: Jinja2 sandbox disabled
   - Node: SSR includes using eval
   - JSP: dynamic imports

---

## PHASE 6 — SAFETY PRACTICES (Professional Standard)

**Objective:** Operate safely in hardened or monitored environments.

### Methodology

1. **No destructive traffic**
   - Only: harmless text files, harmless evaluation tests, path-normalization tests

2. **Logging every step**
   - Document: Requests, responses, test file contents, server logs, timing observations

3. **Never escalate past observed impact**
   - Confirm the capability, not exploit it

4. **Respect all monitoring and detection boundaries**
   - Sending even slightly suspicious payloads in hardened SOC-monitored systems triggers alerts
   - This workflow avoids them

5. **Provide impact modeling instead of exploitation**
   - Final reports phrase impact like:
     - "If the system executes included content, then RCE would be possible."
   - **Without ever performing that step**

---

## Integration with Bug Bounty Bootcamp

This methodology aligns with:

- **Chapter 18 (RCE):** Mechanisms of code injection & file inclusion, RCE identification, escalation logic
- **Chapters 5, 16, 22:** Manual endpoint mapping, parameter discovery, code review
- **Throughout Part III:** "Submit safe test payloads → observe behavior" methodology
- **Template Injection chapters:** Interpreter-specific detection examples
- **Code Review Chapter 22:** Manual review flow, pattern-based detection

---

## Safety Guarantees

✅ **No malicious payloads**  
✅ **No code execution attempts**  
✅ **No destructive traffic**  
✅ **Safe for hardened environments**  
✅ **SOC-monitoring friendly**  
✅ **Professional reporting standards**

