# Secure Data Wipe Agent

Desktop app for Windows and Linux. Wipes a folder/file with read-back verification, builds a certificate,
uploads it to the server (https:// address of your server), and can enroll the computer so it shows in the website's **Connected** list.

## Install
* **Windows 10/11:** run `SecureDataWipe-Agent-Setup.exe`. It needs no administrator rights and no Python. Open **Secure Data Wipe** from the Start
  menu or search. Uninstall it under Settings > Apps. Windows warns about an unknown publisher because the installer is not signed.
* **Ubuntu 22.04+ / Debian 12+:** `sudo apt install ./secure-data-wipe.deb`. Open it from the app menu or run `secure-data-wipe`.
  Remove it with `sudo apt remove secure-data-wipe`.
* **Without installing:** with Python 3.10+ (and tkinter), double-click `run_agent.bat` or run `python3 secure_data_wipe_agent.py`.

To update, install the newer version over the old one.

## Where it keeps its files
Windows: `%LOCALAPPDATA%\SecureDataWipe`. Linux: `~/.local/share/secure-data-wipe`. Updates keep everything. Uninstalling deletes the enrollment
token and settings. Only certificates that are not uploaded yet stay in `certificates/`, because they are the only proof of those wipes. Also **Revoke** the computer on the website after uninstalling.

## Build the installers
`installer/windows/build.ps1` and `installer/linux/build-deb.sh` write them to `dist/`. GitHub Actions builds and tests both.

## Use
* **Enroll** (first time only): an Admin adds this computer on the website (Devices -> Add device) and gets an 8-character code. Enter the
  server address and the code. You cannot sign in before this.
* **Sign in** with a Technician/Admin account every time you open the app (password never saved). The computer is then **Online**, in the
  app and on the website, and sends a heartbeat every 10 seconds (computer name, fixed drives and free space). It is **Offline** after you
  sign out, close the app or lose the network, and after 8 hours, when you sign in again.
  `agent_state.json` (in the folder above) holds this computer's secret token: keep it private. "Forget enrollment" stops it;
  an Admin can also Revoke it on the website, after which the agent stops and asks for a new code.
* **Erase**: choose a folder or file. The app scans it (dry run) and shows what is inside. Type the phrase shown -> Erase -> confirm.
  The dots of the circle go out as the files are erased.
* **Certificates**: a certificate file stays on this computer only until the server has it. The app uploads waiting certificates by itself while you
  are signed in (unless "Upload the certificate" is off), then deletes the file. The page keeps a short list (target, date, size) so you can still verify them.
  Download the full certificate from the website. **Activity** shows the log. The computer must be enrolled first: each certificate is signed
  with its secret token, and the server refuses unsigned ones.

The app starts light or dark like Windows. The button at the bottom right changes it and remembers your choice. The circle stands still if
animation effects are turned off in Windows.

## Remote wipe (requested by an Admin on the website)
While someone is signed in, the app can receive a remote wipe request. If this computer's setting is "Code required" (default), a
window appears showing who asked and exactly what will be destroyed; enter the code the Admin gives you to allow it, or press Refuse.
Nothing is erased before you accept. If the Admin turned the code off for this computer, the wipe starts automatically.
It covers either the folders the Admin named or every non-Windows fixed drive (never the Windows drive), uploads one certificate per
item, and reports skipped items. Computers that must be reachable without anyone
signed in need the background agent instead (`secure_data_wipe_headless.py`).

## HTTPS
Both agents refuse unencrypted `http://` servers. For a closed test network, tick "Allow unencrypted HTTP" (desktop agent), or use
`SDW_ALLOW_HTTP=1` with the installers and `--allow-http` with `secure_data_wipe_headless.py enroll`.

## Safety and limits
Before anything is overwritten, the app checks every file. If one is in use, cannot be changed, or also has a name in another place (a hard link),
it refuses the whole target and erases nothing. Refuses drive roots, Windows / Program Files / ProgramData, your whole user-profile folder, this agent's folder, and targets with
links/junctions. Files are deleted only after ALL files are overwritten and verified. Overwriting is not guaranteed physical erasure on SSD/NVMe.
