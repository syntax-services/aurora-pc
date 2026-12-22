# Aurora PC — Muse uses any app on Victor's Windows VPS

The Muse desktop app on the VPS gives file access and computer control,
but terminals/shells are blocked from that control, so Muse cannot run
PowerShell or drive every app through it. Aurora PC closes that gap the
same way Aurora Phone Agent does on the Samsung/Infinix: a small agent on
the machine polls Victor's existing relay outbound over HTTPS and executes
queued commands with real mouse/keyboard input.

## How it fits what already exists
- Relay: `https://phone-relay-pink.vercel.app/api/v3` (phone-agent/relay), unchanged.
- The VPS enrolls as one more device, display name **Aurora PC**, with its
  own device token (per-device identity, lib/device-identity.js). Revoke
  any time from the relay devices route; phones unaffected.
- Muse queues with the master token:
  `POST /api/v3/command {"type":"pc_click","device":"Aurora PC","force":true,"x":500,"y":300}`
  `force:true` is required — pc_* types are not in the relay passive set,
  so the Denver-sleep pacer would otherwise hold them at night.
- Screenshot comes back through the existing frame route
  (`GET /api/frame?device_id=<Aurora PC id>`), same as phone screenshots.
- No inbound ports. Agent polls out, so AWS security group needs nothing
  new (80/443 opened Dec 22 are for Sliver's Caddy, not this).

## Commands
pc_status, pc_screenshot, pc_dump (UI Automation tree of foreground window,
optional OCR via Tesseract), pc_click / pc_move / pc_drag / pc_scroll,
pc_type (real Unicode keystrokes), pc_key (e.g. "ctrl+s", "alt+tab"),
pc_open_app, pc_close_app, pc_list_apps, pc_powershell, pc_file_list /
pc_file_read / pc_file_write, pc_stop, pc_resume.

## Safety
- Auth: relay device token, stored in `~/.aurora-pc/config.json`, ACL-locked
  to Victor's Windows user. Bootstrap token used once at enroll.
- PowerShell: allowlist of first words (Get-*, winget, git, python, ffmpeg,
  Start-Process, file writes...) plus a deny list (recursive delete,
  format, shutdown, defender-disable, iex-from-URL, diskpart...).
  Anything off-allowlist needs `approved:true`, which Muse sets only on
  Victor's explicit word for that command. Deny list wins even then.
- Audit: every command and result appended to `~/.aurora-pc/audit.jsonl`.
- Stop switch: `pc_stop` command, or create `~/.aurora-pc/STOP` on the VPS.
  While stopped, everything except pc_status/pc_resume is refused.
- Muse's own rules still govern what gets queued: no money movement, no
  credential entry, no security approvals tapped for Victor.

## Install (one paste)
Needs this folder reachable: publish to GitHub `syntax-services/aurora-pc`
(parent browser, like Sliver), then on the VPS, PowerShell as Administrator:

    irm https://raw.githubusercontent.com/syntax-services/aurora-pc/main/install.ps1 | iex

Or Muse copies the folder to `C:\aurora-pc` via desktop file access and
Victor runs install.ps1. Either way it prompts once for the relay
bootstrap token, installs Python/Pillow/uiautomation/Tesseract, enrolls,
and registers an at-logon scheduled task with crash restart.

## Limits, plain
- Runs in the logged-on desktop session (screen/input need it). If Victor
  logs out of RDP fully, agent waits until next logon. Locking the screen
  blocks input/screenshot of the desktop.
- 2 GB RAM VPS: agent itself is tiny; OCR/UIA dumps are the heavy parts,
  keep them occasional while Sliver worker runs.
- UAC elevation prompts and the Windows secure desktop cannot be clicked
  by any user-session agent. Installers needing admin still need Victor's
  tap or an already-elevated PowerShell.
- Screenshot is primary monitor only. OCR quality is Tesseract-grade;
  screenshot + Muse's eyes is the reliable read, UIA tree is the fast one.
- Not tested on the real VPS yet: code tested locally against a mock relay
  (tests/test_agent.py). First live proof owed: pc_status + pc_screenshot
  round-trip after install.

## Sync with normal Aurora (one Aurora, many hands)
Aurora PC is NOT a second assistant and has no brain, memory or chat of
its own. It is one more enrolled device ("Aurora PC") in the same relay
fleet as the Samsung and Infinix (phone-relay-pink.vercel.app), with its
own revocable device token. Aurora's brain, conversation, memory and
corrections live server-side in that same relay (Aurora 3.7 core), shared
by every device, so a correction Victor teaches Aurora on the phone is
the same Aurora that later acts through the PC. The PC agent only
executes pc_* hands commands (screenshot, click, type, open app,
PowerShell) queued to it with force:true, and returns results/screenshots
through the same relay routes the phones use.
Exact gap, plain: the Aurora brain-tools do not know pc_* command types
yet, so talking to Aurora on the phone cannot yet drive the PC directly;
Muse queues pc_* commands today. Wiring pc_* into brain-tools is the
next server change. Sync is not claimed proved until, after install:
pc_status + pc_screenshot round-trip live, the device shows in the relay
fleet beside the phones, and a memory/correction readback through Aurora
matches what Victor taught her.
