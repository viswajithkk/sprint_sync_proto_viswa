# Changelog

The server, the desktop app and the background agent share one version number.

## 0.9.0-beta (24 December 2026)

First public beta.

**Server and website**
- Devices, certificates, users with three roles (Admin, Technician, Auditor), logs and a hash-chained audit log.
- A certificate counts only for the device its computer is enrolled as, and must have real dates.
- Public verification of a certificate by ID, hash, transaction or file, without signing in.
- Certificate fingerprints recorded by a smart contract on a local test blockchain.
- Live 3D blockchain map, with a 2D map as the alternative.
- Remote wipe of folders or data drives, with a one-time code on the computer by default.
- Docker setup with HTTPS, for a domain, a public IP address or a private address in a company network.
- A device shows "Files wiped" or "Data drives wiped", so that one erased file no longer looks like a wiped device.
- Certificates of up to 64 MB (about 60,000 files) can be uploaded and checked as a file.
- The certificate list shows and searches all certificates, not only the newest 500.
- Passwords set by an Admin are temporary, wrong guesses from elsewhere no longer lock a user out, and blocked users stay signed out after they are enabled again.
- The audit check notices when the newest entries were deleted.
- After the test blockchain restarts empty, every certificate is recorded again, also when a new certificate arrives first.
- Usernames that differ only in upper and lower case, and serial numbers used twice, are refused.

**Desktop app (Windows and Linux)**
- Refuses files that are in use or have a second name in another folder (hard links) before anything is erased.
- Uploads certificates by itself until the server has them, then deletes the files from the computer.
- Refuses folders with another drive or network share mounted inside, the home folder of any user, and more files than fit in one certificate.
- File names that are not valid text no longer cost a finished wipe its certificate.
- Asks before it closes during a wipe, and then stops the wipe cleanly.
- Wipe with a dry run, a typed confirmation, read-back verification and a certificate.
- Installers for Windows 10/11 and for Ubuntu 22.04+ / Debian 12+.
- Light and dark look around one moving circle that shows the state.

**Both agents**
- A wipe of all data drives reports what it left out (drives that cannot be read, deleted files in the Recycle Bin, folders of Windows), and then the device is not shown as "Data drives wiped".

**Background agent (Windows and Linux)**
- Refuses its own folder and everything in it.
- Runs without a window, for computers that an IT team wipes remotely.
- Enrolling a computer again while the agent is running works.
