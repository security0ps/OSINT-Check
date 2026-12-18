# Contributing to OSINT-Check

Bug reports, documentation fixes, translations and code contributions are welcome. Use English for issues, pull requests, commits and project documentation. Keep user-facing changes available in both English and German.

## Before you start

- Follow the [security policy](SECURITY.md) for suspected vulnerabilities. Keep details out of public issues and pull requests.
- For ordinary bugs, include the version, expected behavior, actual behavior and steps to reproduce with fictional data.
- Discuss new providers, dependencies and changes to what leaves the network in an issue before implementing them.

## Preparing a pull request

1. Create a branch from the latest `main`. Keep the change focused.
2. Add regression tests for behavior changes. Simulate provider responses locally and avoid live requests in automated tests.
3. Format changed Go files with `gofmt`. From the repository root, run the checks below with a compatible Go toolchain.

```sh
go test ./...
go test -race ./...
go vet ./...
```

4. For deployment or interface changes, test a disposable installation following [INSTALL.md](INSTALL.md). Check both languages and any affected exports.
5. Explain the change, privacy implications, tests run and any checks you could not perform. Update documentation where relevant.

Never commit real emails, keys, credentials, private configuration, certificates or identifiable customer data. Review generated code before submitting it.

## Contribution terms

By submitting a contribution for inclusion, you confirm that you have the right to submit it and agree to license your original contribution under the [OSINT-Check Community License v1.0](LICENSE). You retain your rights in your contribution. Identify third-party material, preserve its license and attribution, and update [third-party notices](THIRD_PARTY_NOTICES.md) when needed.
