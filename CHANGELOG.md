# Changelog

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
