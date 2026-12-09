# Sprint Sync Wipe Agent v2.2

Desktop app (Windows; also runs on Linux/macOS). Wipes a folder/file with read-back verification, builds a certificate,
uploads it to the server (http://server.example.org), and can enroll the computer so it shows in the website's **Connected** list.

## Install (Windows)
1. Install Python 3.11+ from python.org (tick "Add python.exe to PATH").
2. Unzip to a folder that holds nothing you want to wipe (e.g. C:\SprintSyncAgent). Replace any older agent files.
3. Double-click `run_agent.bat`.

## Use
* **Server connection** tab -> log in with a Technician/Admin account (password never saved).
* **Device enrollment** (same tab): an Admin opens the website -> Connected -> Add agent, copies the 8-character code, and you
  enter it here -> Enroll this computer. The agent then sends a heartbeat every 10 seconds (computer name, fixed drives and free
  space) and appears Online on the website. It reconnects automatically on every start.
  `agent_state.json` (next to the agent) holds this computer's secret token: keep it private. "Forget enrollment" stops it;
  an Admin can also Revoke it on the website, after which the agent stops and asks for a new code.
* **Secure Wipe** tab -> choose target -> Scan (dry run) -> type the phrase shown -> START WIPE.
* **Certificates** tab -> submit pending certificates, verify, open folder.

## Remote wipe (requested by an Admin on the website)
While enrolled and running, the agent can receive a remote wipe request. If this computer's setting is "Code required" (default), a
window appears showing who asked and exactly what will be destroyed; enter the code the Admin gives you to allow it, or press Cancel to
refuse. Nothing is erased before you accept. If the Admin turned the code off for this computer, the wipe starts automatically.
It covers either the folders the Admin named or every non-Windows fixed drive (never the Windows drive), uploads one certificate per
item, and reports skipped items. Keep the agent running (and the window open) on computers that should be reachable.

## Safety and limits
Refuses drive roots, Windows / Program Files / ProgramData, your whole user-profile folder, this agent's folder, and targets with
links/junctions. Files are deleted only after ALL files are overwritten and verified. Overwriting is not guaranteed physical erasure on SSD/NVMe.
