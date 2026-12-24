# Security

Secure Data Wipe is a beta. Read the [limitations](README.md#limitations-read-before-relying-on-this) before you rely on it.

## Report a vulnerability

Do not open a public issue. Open the **Security** tab of this repository and choose **Report a vulnerability**. Only the maintainers see the report.

Please include:
- the version (shown in the app's title bar, or `version` in `secure-data-wipe/package.json`) and how you installed it
- the steps that show the problem, and what an attacker could do with it

Leave out real passwords, agent tokens, `.env` files and personal data. Test only on computers and servers that you own or may test.

## Supported versions

Only the latest version gets security fixes.

## Already known

These are described in the limitations and are not vulnerabilities by themselves:
- The test blockchain uses Hardhat's public test key and forgets everything when it restarts.
- Overwriting files does not guarantee physical erasure on SSDs and cloud disks.
- An administrator of a computer can read that computer's agent token.
- `npm audit` reports problems in the test blockchain's packages (Hardhat). They never ship with the server. Keep port 8545 closed.
