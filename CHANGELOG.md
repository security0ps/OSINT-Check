# Changelog

## 1.8.0

### Added

- Look for warning signs inside email attachments: macros in Office files (including old `.doc` and `.xls` files), Office files that load content from the internet, password-protected ZIP and Office files, risky files inside ZIP and Office files, disguised programs and content that does not match the file extension. Nothing is run or stored, and attachments are never sent to an outside service. See [what the check cannot do](README.md#email-analysis).
- Warn if the display name of a sender contains an email address with a different domain than the real sender, or mentions one of your `internal_domains` although the email comes from an external address.

### Changed

- Read the real address of senders with a non-standard `From` header such as `boss@company.example <someone@else.example>`. Version 1.7.1 showed no sender domain for them.

- Use a logo with a transparent background. The browser tab icon adapts to light and dark tabs.

### Updating

Follow [the update instructions](INSTALL.md#updating-to-a-new-version). No configuration changes are needed. Users are signed out during the restart.

## 1.7.1

### Fixed

- Recognize host names with an underscore (`my_site.example.com`) or with hyphens in the third and fourth position (`r4---sn-abc.example.com`) again. Version 1.7.0 listed them as not recognized, did not check them and left links to such hosts out of the email analysis.

### Updating

Follow [the update instructions](INSTALL.md#updating-to-a-new-version). No configuration changes are needed. Users are signed out during the restart. If you checked emails or URLs with 1.7.0, check values listed as not recognized again.

## 1.7.0

### Added

- Show a status for every source under **Sources**: operational, rate limited, authentication failed, connection failed, TLS certificate error, DNS resolution failed, timeout, service error, invalid response, not configured, not tested, stale or disabled, with the cause, the last request, the last success and the daily quota.
- Add a user-initiated **Test connection** button per source. It sends one request with a fixed test value, respects the source limits, never runs twice in parallel and is not retried.
- Add a **Print / PDF** report with header, executive summary, email analysis, detailed findings and a disclaimer. Values are defanged, query values are masked and email addresses are shortened.
- Read Microsoft `Authentication-Results` headers without an authserv-id and show `compauth`.
- Report the number of independent source groups with findings and of conflicting groups in each assessment.

### Changed

- Normalize host names according to Unicode UTS 46 (IDNA2008) with `golang.org/x/net/idna`. Equivalent spellings of internal domains are now recognized as internal instead of being rejected.
- Accept DKIM signatures after their expiry time (`x=`) if they are otherwise valid, and show the expiry. Many newsletter services limit signatures to a few hours, so emails checked later were never confirmed. RFC 6376 allows both behaviours.
- Emails saved from Outlook or Exchange whose text changed after a valid header signature show "cannot be verified" instead of a forgery warning.
- The Markdown export button is now labelled "Markdown".

### Security improvements

- Treat empty, incomplete, malformed or foreign answers from urlscan.io, AlienVault OTX, CIRCL hashlookup, MalwareBazaar, URLhaus, RDAP and Feodo Tracker as errors of the source, never as "no finding" or "known file".
- Distinguish invalid keys (HTTP 401) from missing permissions (HTTP 403) and classify DNS, proxy, TLS, timeout and connection errors. Messages contain only the service host name, never a proxy address, path or key.
- Add simulated tests for malformed answers and HTTP 401, 403, 429 and 5xx on every remote source.
- Build with Go 1.27.5, which contains upstream security fixes.

### Known limitations

- Homoglyphs (look-alike letters from other scripts) form different domains and are not excluded as internal.
- The integrations are tested with simulated responses, not against the real services. Run **Test connection** once per source after updating.
- The PDF report was tested in Chromium. Page numbers depend on browser support for CSS page margin boxes.

### Updating

Follow [the update instructions](INSTALL.md#updating-to-a-new-version). No configuration changes are needed. Existing passwords, API keys, lists, configuration and Docker volumes are retained; users are signed out during the restart.

## 1.6.0

### Added

- Analyze `.eml` emails in memory, extract indicators and attachment hashes, and display sender, link and attachment warnings.
- Verify DKIM signatures and evaluate alignment with the visible sender domain using DMARC policy.
- Include email summaries, indicator origins and check completeness in exports.
- Refresh the screenshots and English installation documentation.

### Security improvements

- Use the DKIM header reader to detect duplicate sender fields. Ambiguous or unreadable headers cannot produce a confirmed sender result.
- Add regression cases for malformed intervening headers, folded fields, multiple addresses and valid signed messages.
- Bound DKIM signed-header lists and index header selection to avoid repeated full-header scans.
- Bound IP-address parsing work and require exact domain alignment when a DMARC policy lookup fails.
- Reject selected obfuscated hostname characters.

### Known limitations

- Unicode normalization for internal-domain exclusions is incomplete. Equivalent spellings may bypass the filter and disclose indicators to configured external services.
- Intended for trusted teams on an internal network or VPN. A confirmed DKIM result is not a guarantee that an email is safe.
- Live third-party service integrations require validation with your configured accounts.

### Updating

Follow [the update instructions](INSTALL.md#updating-to-a-new-version). Existing configuration and Docker volumes are retained; users are signed out during a restart.
