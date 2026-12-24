# Changelog

The server, the desktop app and the background agent share one version number.

## 0.9.0-beta (not released yet)

First public beta.

**Server and website**
- Devices, certificates, users with three roles (Admin, Technician, Auditor), logs and a hash-chained audit log.
- Public verification of a certificate by ID, hash, transaction or file, without signing in.
- Certificate fingerprints recorded by a smart contract on a local test blockchain.
- Live 3D blockchain map, with a 2D map as the alternative.
- Remote wipe of folders or data drives, with a one-time code on the computer by default.
- Docker setup with HTTPS, for a domain or a public IP address.

**Desktop app (Windows and Linux)**
- Wipe with a dry run, a typed confirmation, read-back verification and a certificate.
- Installers for Windows 10/11 and for Ubuntu 22.04+ / Debian 12+.
- Light and dark look around one moving circle that shows the state.

**Background agent (Windows and Linux)**
- Runs without a window, for computers that an IT team wipes remotely.
