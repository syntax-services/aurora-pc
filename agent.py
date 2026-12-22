#!/usr/bin/env python3
"""Aurora PC agent: lets Muse use any app on Victor's Windows VPS.

Polls the existing Aurora phone relay v3 as an enrolled device named
"Aurora PC". Base is https://phone-relay-pink.vercel.app/api/v3, the same
v3 queue Muse posts commands to (phones reach it via the /v3 rewrite of
their hardcoded /device/poll; polling bare /device/poll lands on
the old v2 queue, where pc_* commands queued on v3 never arrive):
  POST /api/v3/devices/enroll  (bootstrap token, once)
  POST /api/v3/device/poll     (long-poll, wait_ms)
  POST /api/v3/device/results  (command results)
  POST /api/v3/device/frame    (screenshot JPEG bytes)
Muse queues work with the master token:
  POST /api/v3/command {type:"pc_click", device:"Aurora PC", force:true, x:.., y:..}
force:true matters: pc_* types are not in the relay passive set, so without
it the Denver-sleep pacer can hold them.

Commands: pc_status, pc_screenshot, pc_dump (UIA tree + OCR if available),
pc_click, pc_move, pc_drag, pc_scroll, pc_type, pc_key, pc_open_app,
pc_close_app, pc_list_apps, pc_powershell, pc_file_list, pc_file_read,
pc_file_write, pc_stop, pc_resume.

Safety: device token auth (relay), PowerShell allowlist + deny patterns,
audit log (audit.jsonl), stop switch (STOP file or pc_stop; pc_resume or
delete the file). Money/credential entry is refused by policy text in
results, not by code: Muse's own rules govern what it queues.
"""
import base64, ctypes, hashlib, json, os, platform, re, shutil, subprocess
import sys, time, urllib.request, uuid
from pathlib import Path

ROOT = Path(os.environ.get("AURORA_PC_HOME", Path.home() / ".aurora-pc"))
ROOT.mkdir(parents=True, exist_ok=True)
CONFIG = ROOT / "config.json"
AUDIT = ROOT / "audit.jsonl"
STOP = ROOT / "STOP"
IS_WIN = platform.system() == "Windows"
RELAY = os.environ.get("AURORA_RELAY_URL", "https://phone-relay-pink.vercel.app/api/v3").rstrip("/")

# ---------- audit / stop ----------
def audit(event, **kw):
    rec = {"at": time.time(), "event": event, **kw}
    with open(AUDIT, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")

def stopped():
    return STOP.exists()

# ---------- relay client ----------
def http_json(path, token, body=None, raw=None, timeout=30):
    req = urllib.request.Request(RELAY + path, method="POST",
        data=raw if raw is not None else json.dumps(body or {}).encode(),
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/octet-stream" if raw is not None else "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
        return json.loads(data or b"{}")

def load_config():
    if CONFIG.exists():
        return json.loads(CONFIG.read_text())
    return {}

def save_config(cfg):
    CONFIG.write_text(json.dumps(cfg, indent=2))
    if IS_WIN:  # lock token file to this user
        subprocess.run(["icacls", str(CONFIG), "/inheritance:r",
                        "/grant:r", f"{os.environ.get('USERNAME','')}:F"],
                       capture_output=True)

def enroll(bootstrap_token):
    cfg = load_config()
    if cfg.get("device_token"):
        return cfg
    device_id = cfg.get("device_id") or str(uuid.uuid4())
    out = http_json("/devices/enroll", bootstrap_token, {
        "device_id": device_id, "display_name": "Aurora PC",
        "model": platform.node(), "manufacturer": "Windows VPS"})
    token = out.get("device_token") or out.get("token")
    if not token:
        raise RuntimeError(f"enroll failed: {out}")
    cfg.update(device_id=device_id, device_token=token)
    save_config(cfg)
    audit("enrolled", device_id=device_id)
    return cfg

# ---------- Windows input (ctypes, no deps) ----------
if IS_WIN:
    user32 = ctypes.windll.user32
    MOUSEEVENTF = {"move": 0x0001, "leftdown": 0x0002, "leftup": 0x0004,
                   "rightdown": 0x0008, "rightup": 0x0010, "wheel": 0x0800,
                   "absolute": 0x8000}
    VK = {"enter": 0x0D, "tab": 0x09, "esc": 0x1B, "escape": 0x1B, "space": 0x20,
          "backspace": 0x08, "delete": 0x2E, "up": 0x26, "down": 0x28,
          "left": 0x25, "right": 0x27, "home": 0x24, "end": 0x23,
          "pageup": 0x21, "pagedown": 0x22, "ctrl": 0x11, "alt": 0x12,
          "shift": 0x10, "win": 0x5B, **{f"f{i}": 0x6F + i for i in range(1, 13)}}

    def screen_size():
        return user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)

    def mouse(x=None, y=None, action="move", wheel=0):
        w, h = screen_size()
        flags = MOUSEEVENTF[action]
        ax = ay = 0
        if x is not None and y is not None:
            flags |= MOUSEEVENTF["absolute"]
            ax, ay = int(x * 65535 / max(w - 1, 1)), int(y * 65535 / max(h - 1, 1))
        user32.mouse_event(flags, ax, ay, wheel, 0)

    def key_event(vk, down=True):
        user32.keybd_event(vk, 0, 0 if down else 0x0002, 0)

    def type_text(text):
        # Unicode injection, layout-independent (same idea as phone keyboard rule:
        # every character really typed, autocorrect cannot exist here).
        KEYEVENTF_UNICODE, KEYEVENTF_KEYUP = 0x0004, 0x0002
        class KEYBDINPUT(ctypes.Structure):
            _fields_ = [("wVk", ctypes.c_ushort), ("wScan", ctypes.c_ushort),
                        ("dwFlags", ctypes.c_uint), ("time", ctypes.c_uint),
                        ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong))]
        class INPUT(ctypes.Structure):
            _fields_ = [("type", ctypes.c_uint), ("ki", KEYBDINPUT),
                        ("pad", ctypes.c_ubyte * 8)]
        for ch in text:
            for flags in (KEYEVENTF_UNICODE, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP):
                inp = INPUT(type=1, ki=KEYBDINPUT(0, ord(ch), flags, 0, None))
                user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
            time.sleep(0.008)

    def screenshot_jpeg(max_w=1280, quality=70):
        """GDI capture -> JPEG via Pillow if present, else PowerShell System.Drawing."""
        try:
            from PIL import ImageGrab
            import io
            img = ImageGrab.grab()
            if img.width > max_w:
                img = img.resize((max_w, int(img.height * max_w / img.width)))
            buf = io.BytesIO(); img.convert("RGB").save(buf, "JPEG", quality=quality)
            return buf.getvalue()
        except ImportError:
            tmp = ROOT / "frame.jpg"
            ps = ("Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
                  "$b=[Windows.Forms.Screen]::PrimaryScreen.Bounds;"
                  "$bmp=New-Object Drawing.Bitmap $b.Width,$b.Height;"
                  "$g=[Drawing.Graphics]::FromImage($bmp);"
                  "$g.CopyFromScreen($b.Location,[Drawing.Point]::Empty,$b.Size);"
                  f"$bmp.Save('{tmp}',[Drawing.Imaging.ImageFormat]::Jpeg)")
            subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                           capture_output=True, timeout=30)
            return tmp.read_bytes()

    def uia_dump(max_nodes=300):
        """Accessibility tree of the foreground window (uiautomation pkg, optional)."""
        try:
            import uiautomation as auto
        except ImportError:
            return {"error": "uiautomation not installed; use screenshot+OCR"}
        win = auto.GetForegroundControl()
        nodes = []
        def walk(ctrl, depth=0):
            if len(nodes) >= max_nodes or depth > 12:
                return
            r = ctrl.BoundingRectangle
            nodes.append({"name": ctrl.Name, "type": ctrl.ControlTypeName,
                          "rect": [r.left, r.top, r.right, r.bottom]})
            for child in ctrl.GetChildren():
                walk(child, depth + 1)
        walk(win)
        return {"window": win.Name, "nodes": nodes}

    def ocr_text():
        exe = shutil.which("tesseract")
        if not exe:
            return {"error": "tesseract not installed"}
        img = ROOT / "ocr.jpg"; img.write_bytes(screenshot_jpeg(1920, 85))
        out = subprocess.run([exe, str(img), "stdout"], capture_output=True,
                             text=True, timeout=60)
        return {"text": out.stdout[:8000]}
else:
    def screen_size(): return (0, 0)
    def mouse(*a, **k): raise RuntimeError("Windows only")
    def key_event(*a, **k): raise RuntimeError("Windows only")
    def type_text(t): raise RuntimeError("Windows only")
    def screenshot_jpeg(*a, **k): raise RuntimeError("Windows only")
    def uia_dump(): return {"error": "Windows only"}
    def ocr_text(): return {"error": "Windows only"}

# ---------- PowerShell guard ----------
PS_DENY = [r"\bRemove-Item\b.*-Recurse", r"\bFormat-Volume\b", r"\bStop-Computer\b",
           r"\bRestart-Computer\b", r"reg\s+delete", r"\bnet\s+user\b.*\/add",
           r"Disable-WindowsDefender", r"Set-MpPreference.*-Disable",
           r"\bInvoke-Expression\b.*https?://", r"\biex\b.*https?://",
           r"cipher\s+/w", r"\bdiskpart\b", r"Remove-Item\s+.*C:\\Windows"]
PS_ALLOW_PREFIX = tuple(os.environ.get(
    "AURORA_PC_PS_ALLOW",
    "Get-,Test-,Select-,Where-,Sort-,Measure-,Out-,Write-Host,irm,Invoke-RestMethod,"
    "Invoke-WebRequest,Start-Process,Stop-Process,New-Item,Set-Content,Add-Content,"
    "Copy-Item,Move-Item,winget,git,python,node,npm,pip,ffmpeg,yt-dlp,caddy,echo,cd,ls,dir,cat,type"
).split(","))

def run_powershell(script, timeout=120, approved=False):
    for pat in PS_DENY:
        if re.search(pat, script, re.I):
            return {"ok": False, "error": f"refused by deny rule: {pat}"}
    first = script.strip().split()[0] if script.strip() else ""
    if not approved and not first.startswith(PS_ALLOW_PREFIX):
        return {"ok": False, "error": f"'{first}' not on allowlist; queue with approved:true "
                "only on Victor's explicit word for that command"}
    if not IS_WIN:
        return {"ok": False, "error": "Windows only"}
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, timeout=timeout)
    return {"ok": p.returncode == 0, "exit": p.returncode,
            "stdout": p.stdout[-8000:], "stderr": p.stderr[-2000:]}

# ---------- command dispatch ----------
def handle(cmd, cfg):
    t, a = cmd.get("type", ""), cmd
    if t == "pc_stop":
        STOP.write_text(str(time.time())); return {"ok": True, "stopped": True}
    if t == "pc_resume":
        STOP.unlink(missing_ok=True); return {"ok": True, "stopped": False}
    if stopped() and t != "pc_status":
        return {"ok": False, "error": "Aurora PC stop switch is on"}
    if t == "pc_status":
        w, h = screen_size()
        return {"ok": True, "host": platform.node(), "os": platform.platform(),
                "screen": [w, h], "stopped": stopped(),
                "python": platform.python_version(), "device_name": "Aurora PC",
                "relay": RELAY, "shared_aurora_brain": True,
                "role": "hands only - brain/memory/corrections are server-side in the shared Aurora relay, same as the phones"}
    if t == "pc_screenshot":
        jpg = screenshot_jpeg(a.get("max_w", 1280))
        http_json(f"/device/frame?command_id={cmd['id']}",
                  cfg["device_token"], raw=jpg)
        return {"ok": True, "bytes": len(jpg),
                "sha256": hashlib.sha256(jpg).hexdigest()[:16]}
    if t == "pc_dump":
        out = {"ok": True, "uia": uia_dump()}
        if a.get("ocr"):
            out["ocr"] = ocr_text()
        return out
    if t == "pc_move":
        mouse(a["x"], a["y"]); return {"ok": True}
    if t == "pc_click":
        btn = a.get("button", "left")
        for _ in range(int(a.get("count", 1))):
            mouse(a["x"], a["y"], f"{btn}down"); time.sleep(0.05)
            mouse(a["x"], a["y"], f"{btn}up"); time.sleep(0.08)
        return {"ok": True}
    if t == "pc_drag":
        mouse(a["x1"], a["y1"], "leftdown"); time.sleep(0.1)
        steps = 12
        for i in range(1, steps + 1):
            mouse(a["x1"] + (a["x2"] - a["x1"]) * i // steps,
                  a["y1"] + (a["y2"] - a["y1"]) * i // steps)
            time.sleep(0.02)
        mouse(a["x2"], a["y2"], "leftup"); return {"ok": True}
    if t == "pc_scroll":
        mouse(a.get("x"), a.get("y"), "wheel", int(a.get("amount", -360)))
        return {"ok": True}
    if t == "pc_type":
        type_text(a["text"]); return {"ok": True, "chars": len(a["text"])}
    if t == "pc_key":
        keys = [k.strip().lower() for k in a["keys"].split("+")]
        vks = [VK[k] if k in VK else ord(k.upper()) for k in keys]
        for vk in vks: key_event(vk, True)
        time.sleep(0.05)
        for vk in reversed(vks): key_event(vk, False)
        return {"ok": True}
    if t == "pc_open_app":
        target = a["app"]
        if IS_WIN:
            os.startfile(target) if os.path.exists(target) else \
                subprocess.Popen(["powershell", "-NoProfile", "-Command",
                                  f"Start-Process '{target}'"])
        return {"ok": True, "opened": target}
    if t == "pc_close_app":
        return run_powershell(f"Stop-Process -Name '{a['app']}' -ErrorAction Stop")
    if t == "pc_list_apps":
        return run_powershell(
            "Get-Process | Where-Object MainWindowTitle | "
            "Select-Object ProcessName,Id,MainWindowTitle | ConvertTo-Json")
    if t == "pc_powershell":
        return run_powershell(a["script"], int(a.get("timeout", 120)),
                              bool(a.get("approved")))
    if t == "pc_file_list":
        p = Path(a["path"]).expanduser()
        return {"ok": True, "entries": [
            {"name": e.name, "dir": e.is_dir(),
             "size": e.stat().st_size if e.is_file() else None}
            for e in sorted(p.iterdir())[:200]]}
    if t == "pc_file_read":
        data = Path(a["path"]).expanduser().read_bytes()[:200_000]
        return {"ok": True, "text": data.decode("utf-8", "replace")}
    if t == "pc_file_write":
        p = Path(a["path"]).expanduser(); p.parent.mkdir(parents=True, exist_ok=True)
        if a.get("b64"):
            p.write_bytes(base64.b64decode(a["b64"]))
        else:
            p.write_text(a.get("text", ""), encoding="utf-8")
        return {"ok": True, "bytes": p.stat().st_size}
    return {"ok": False, "error": f"unknown command {t}"}

def poll_once(cfg, wait_ms=15000):
    out = http_json("/device/poll", cfg["device_token"],
                    {"device": "Aurora PC", "model": platform.node(), "kind": "pc",
                     "shared_aurora_brain": True,
                     "wait_ms": wait_ms}, timeout=wait_ms / 1000 + 15)
    results = []
    for cmd in out.get("commands", []):
        audit("command", id=cmd.get("id"), type=cmd.get("type"))
        try:
            res = handle(cmd, cfg)
        except Exception as e:  # never die on one command
            res = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        audit("result", id=cmd.get("id"), ok=res.get("ok"),
              error=res.get("error"))
        results.append({"id": cmd["id"], **res})
    if results:
        http_json("/device/results", cfg["device_token"], {"results": results})
    return len(results)

def main():
    cfg = load_config()
    if not cfg.get("device_token"):
        token = os.environ.get("AURORA_BOOTSTRAP_TOKEN") or \
            input("Paste Aurora relay bootstrap token: ").strip()
        cfg = enroll(token)
    audit("start", host=platform.node())
    print(f"Aurora PC online as device {cfg['device_id']} via {RELAY}")
    print(f"Stop switch: create {STOP} or queue pc_stop. Audit: {AUDIT}")
    backoff = 2
    while True:
        try:
            poll_once(cfg)
            backoff = 2
        except KeyboardInterrupt:
            break
        except Exception as e:
            audit("poll_error", error=str(e))
            time.sleep(backoff); backoff = min(backoff * 2, 60)

if __name__ == "__main__":
    main()
