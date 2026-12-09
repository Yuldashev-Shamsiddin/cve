# Ponzu CMS — Unauthenticated Admin Account Takeover via Predictable Password-Recovery Key

**Researcher:** Shamsiddin Yuldashev

Published as a public reference for coordinated CVE assignment (via VulnCheck as CNA). The
Ponzu CMS project is archived/abandoned and provides no security policy or private
vulnerability-reporting channel, so coordinated private disclosure to the maintainer was not
possible.

## Summary

| Field | Value |
|---|---|
| Product | Ponzu CMS (`github.com/ponzu-cms/ponzu`) |
| Affected version | Upstream `master` at commit `5c57b55` (snapshot 2026-11-25); earlier releases likely affected |
| Vulnerability type | CWE-338 (use of a cryptographically weak PRNG), CWE-640 (weak password-recovery mechanism) |
| Attack vector | Network, unauthenticated |
| Privileges required | None (the admin's email address is required) |
| User interaction | None |
| Impact | Full admin account takeover: content, configuration, users, addons |
| CVSS 3.1 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8 (Critical)** |

## Affected code

- `system/db/user.go`, `SetRecoveryKey` (around lines 217–233):
  ```go
  r := rand.New(rand.NewSource(time.Now().Unix()))
  key := fmt.Sprintf("%d", r.Int63())
  ```
- `system/admin/handlers.go`, `forgotPasswordHandler` (around lines 640–700): generates the key during the request. The HTTP response `Date` header reveals the server time to one-second resolution.
- `system/admin/handlers.go`, `recoveryKeyHandler` (around lines 739–820): accepts the stored key and sets a new password. No expiry, no single use, no rate limit.
- Routes: `system/admin/server.go` lines 28–29.

Related, lower-severity issue: `system/admin/user/auth.go` (lines 27 and 96–104) uses `math/rand` seeded from `time.Now().Unix()` as a fallback when `crypto/rand` fails during salt generation.

## Description

`POST /admin/recover` generates the password-recovery key from a `math/rand` source seeded with the current Unix second (`rand.NewSource(time.Now().Unix())`). The key is emailed to the admin, but it is fully determined by a timestamp that the server itself discloses in the HTTP `Date` header of the response.

An anonymous attacker who knows the admin's email address can:
1. Request recovery for that address (`POST /admin/recover`).
2. Read the `Date` header and convert it to a Unix second `T`, then compute the key for `T` plus or minus a few seconds.
3. Submit each candidate to `POST /admin/recover/key` with a new password.
4. Log in with the new password.

The reset does not require access to the admin's mailbox. After the attack, the original password no longer works and the attacker controls the admin account.

## Reproduction (verified on a local build)

Built from source with Go 1.24 modules and run as a minimal server performing the same startup as `ponzu serve admin,api`, on `127.0.0.1:8080`.

1. Setup: `POST /admin/init` with `email`, `password`, `name`, `domain`, `http_port`.
2. Attacker (unauthenticated): `POST /admin/recover` as `multipart/form-data` with `email=<admin email>`. Read the `Date` response header and convert it to Unix seconds `T`.
3. Compute `rand.New(rand.NewSource(s)).Int63()` for each `s` in `T-3 .. T+3`.
4. For each candidate, `POST /admin/recover/key` as `multipart/form-data` with `email`, `key`, and a new `password`.
   - Wrong seconds returned HTTP 400.
   - The correct second returned HTTP 302 (key accepted, password changed).
5. `POST /admin/login` with the new password returns 302 to `/admin` and sets `_token`. The original password is rejected; with the new `_token`, `GET /admin/configure` returns 200.

## Impact

- Any anonymous attacker who knows or can obtain the admin email can take over the admin account.
- Admin email addresses are frequently public (contact pages, git history, WHOIS).
- No user interaction and no mailbox access are required.

## Suggested fix

1. Generate the recovery key with `crypto/rand`, at least 128 bits.
2. Make the key single-use and delete it on the first attempt, whether or not it matches.
3. Expire the key after a short window (e.g. ~15 minutes).
4. Rate-limit `/admin/recover` and `/admin/recover/key` per IP and per email.
5. Do not reveal timing signals in recovery responses.
6. Replace the `math/rand` salt fallback in `system/admin/user/auth.go` with a hard failure.
7. Invalidate existing `_token` sessions when the password changes.

## Prior CVEs

No existing GitHub Security Advisory or CVE was found for this issue. The only prior Ponzu CVE, CVE-2020-24130, is a different bug (CSRF in Ponzu 0.11.0).
