# Security Research — Vulnerability Disclosures

Proof-of-concept write-ups for security vulnerabilities discovered through my own
research and disclosed responsibly through coordinated channels (CNA / CVE process).

All testing was performed against **local instances** that I deployed myself, on
software that is publicly and freely distributed. These write-ups are published as
technical references for the corresponding CVE requests.

**Researcher:** Shamsiddin Yuldashev

## Findings

| # | Product | Type | Component | Severity |
|---|---------|------|-----------|----------|
| 1 | SourceCodester Basic Hotel Online Reservation System 1.0 | SQL Injection (unauth) | `admin/login.php` (username/password) | Critical (CVSS 9.8) |
| 2 | SourceCodester Basic Hotel Online Reservation System 1.0 | SQL Injection (unauth) | `add_query_reserve.php` (guest fields) | Critical (CVSS 9.8) |
| 3 | SourceCodester Basic Hotel Online Reservation System 1.0 | SQL Injection + Missing Auth (unauth) | `admin/delete_account.php` (`admin_id`) | Critical (CVSS 9.8) |

See the individual `.md` files in this repository for full details and reproduction steps.

## Disclaimer

This content is provided for educational and defensive security purposes. All findings
were produced against self-hosted local test instances and reported through responsible
disclosure. Do not use this information against systems you do not own or are not
authorized to test.
