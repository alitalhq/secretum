# Security policy

secretum's only promise is privacy, so security reports are the most valuable contribution.

## Reporting

Please **do not** open a public issue. Use GitHub's
[private vulnerability reporting](https://github.com/alitalhq/secretum/security/advisories/new).
You will get an answer within 7 days; fixes are disclosed within 90 days, crediting you unless
you prefer otherwise.

## In scope

- Cryptography: key derivation, key wrapping, sealing, attestation, recovery.
- The file format: anything that lets content, or more metadata than documented, be recovered
  without the password, or lets files be forged or swapped without detection.
- Plaintext reaching the disk, logs, the scrollback, or error messages.

## Out of scope

- An attacker who can run code as you (malware, keyloggers, a modified binary).
- Coercion to reveal the password.
- Deleting vault files (encryption does not prevent deletion; keep backups).
