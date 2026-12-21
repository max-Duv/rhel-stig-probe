# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.0.x   | Yes       |
| < 1.0   | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in rhel-stig-probe, please report it responsibly:

1. **Do not** open a public GitHub issue for security vulnerabilities.
2. Email the maintainer with a description of the vulnerability, reproduction steps, and potential impact.
3. Allow reasonable time for a fix before public disclosure.

## Security Considerations

- **Air-gapped operation**: This tool is designed to run on air-gapped systems. It has zero external dependencies and makes no network calls during scanning.
- **XML parsing**: XCCDF/SCAP XML parsing uses defused XML expansion to prevent XXE attacks.
- **Input validation**: All file path inputs are validated. The `--stem` argument rejects path separators to prevent directory traversal.
- **Output sanitization**: All reporters sanitize special characters appropriate to their format (XML entities, CSV escaping, HTML encoding, shell quoting, Jinja2 template neutralization).
- **Plugin isolation**: Custom probe plugins are loaded in a try/except boundary. A crashing or malicious plugin cannot prevent the core scan from completing.
- **Evidence integrity**: Evidence bundles include SHA-256 checksums for tamper detection, with optional GPG signing.
- **Remote scanning**: The `remote-scan` subcommand uses the system SSH binary with standard authentication. The self-contained collector script runs read-only checks only.
