# Contributing

Keep changes small and reproducible. Only original benign static decorative
fixtures are in scope; do not add real or private geometry, external asset
URLs, weapons, CAD certification claims, credentials or account data.

1. Describe the specific false PASS/FAIL/HOLD or usability problem with a
   minimal synthetic fixture and exact expected state.
2. Preserve strict selection limits, identity binding, fail-closed unknown
   handling and report redaction. Do not infer missing volume or topology
   evidence as zero.
3. Run `python3 -m unittest discover -s tests -v` with Python 3.12 and Node.js
   available for the DOM harness. Include the command and actual result.
4. Run the mixed batch quickstart into a fresh output and verify the HTML
   report. Distinguish parser/metric evidence, browser rendering, and synthetic
   fixture tests from live/production claims.

For significant changes, seek independent review of exact source and tests.
Use the security-report process for vulnerabilities.
