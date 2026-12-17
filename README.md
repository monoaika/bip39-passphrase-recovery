# BIP39 Passphrase Recovery

BIP39 Passphrase Recovery is an open-source toolkit for bip39 passphrase work, covering offline recovery, BIP39 format validation, and batch scanning of wallet backups and keys.

## Download

| System | Format | Release |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/bip39-passphrase-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/bip39-passphrase-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/bip39-passphrase-linux-x86_64.tar.gz) |

Validation and derivation steps run entirely offline against bundled data.

## What's New

The release adds candidate passphrase checks, clearer BIP39 validation diagnostics, and batch reports for consistent offline scanning.

<img src="screenshots/bip39-passphrase-windows-8f7479.jpg" width="630" alt="bip39-passphrase Windows">

<details><summary>More screenshots</summary>

<img src="screenshots/bip39-passphrase-linux-a2eabb.jpg" width="650" alt="bip39-passphrase Linux">

<img src="screenshots/bip39-passphrase-macos-2597ba.jpg" width="550" alt="bip39-passphrase macOS">

</details>

Save each report for later comparison and audit review.

## Output

Provide wallet backups or seed inputs, configure candidate passphrases, and run local validation to collect matching results.

The report shows validated candidates, BIP39 status, and per-backup recovery outcomes with concise diagnostic messages.

![bip39-passphrase output summary](screenshots/bip39-passphrase-view1-18d328.jpg)

Review generated artifacts on a separate offline device before using them elsewhere. Clear diagnostics identify malformed records without exposing full secret material.

## Changelog

Release notes and checksum details live in [CHANGELOG.md](CHANGELOG.md) and [CHECKSUMS.md](CHECKSUMS.md).

- Added candidate passphrase scanning with offline validation.
- Improved BIP39 format diagnostics and batch summaries.
- Updated release archives and checksum manifests.
- Keep candidate lists and output reports together for repeatable local checks.

## License

Released under the MIT license. See [LICENSE](LICENSE).
