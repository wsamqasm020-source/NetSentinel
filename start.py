import ctypes
import hashlib
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path


ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"
URL = "http://127.0.0.1:8001"
LOCK_FILE = Path(tempfile.gettempdir()) / (
    "netsentinel-" + hashlib.sha256(str(ROOT).encode("utf-8")).hexdigest()[:16] + ".lock"
)


def elevate_if_needed():
    if os.name != "nt" or ctypes.windll.shell32.IsUserAnAdmin():
        return False
    shell_execute = ctypes.windll.shell32.ShellExecuteW
    shell_execute.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_int,
    ]
    shell_execute.restype = ctypes.c_void_p
    arguments = subprocess.list2cmdline([str(ROOT / "start.py"), *sys.argv[1:]])
    result = shell_execute(
        None, "runas", sys.executable, arguments, str(ROOT), 1
    )
    if not result or result <= 32:
        raise RuntimeError("Administrator permission is required to monitor network connections.")
    return True


def acquire_lock():
    lock_file = LOCK_FILE.open("a+b")
    if os.name == "nt":
        import msvcrt

        lock_file.seek(0)
        try:
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as error:
            lock_file.close()
            raise RuntimeError("NetSentinel is already running. Stop its existing window first.") from error
        if os.fstat(lock_file.fileno()).st_size == 0:
            lock_file.seek(0)
            lock_file.write(b"0")
            lock_file.flush()
    return lock_file


def send_start_command(admin_key):
    request = urllib.request.Request(
        f"{URL}/api/control",
        data=b'{"command":"start"}',
        headers={"X-API-Key": admin_key, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.status != 200:
            raise RuntimeError("Could not start monitoring.")


def main():
    if elevate_if_needed():
        return
    lock_file = acquire_lock()
    agent_key = secrets.token_urlsafe(32)
    admin_key = secrets.token_urlsafe(32)
    env = os.environ.copy()
    env.update(NS_AGENT_KEY=agent_key, NS_ADMIN_KEY=admin_key, NS_SERVER=URL)

    processes = []
    try:
        server = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn", "main:app",
                "--host", "0.0.0.0", "--port", "8001",
            ],
            cwd=BACKEND,
            env=env,
        )
        processes.append(server)

        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if server.poll() is not None:
                raise RuntimeError("Could not start the server; check whether port 8001 is already in use.")
            try:
                with urllib.request.urlopen(URL, timeout=1):
                    break
            except (OSError, urllib.error.URLError):
                time.sleep(0.25)
        else:
            raise RuntimeError("The server did not respond within 20 seconds.")

        send_start_command(admin_key)
        agent = subprocess.Popen(
            [sys.executable, str(ROOT / "agent" / "agent.py")],
            cwd=ROOT,
            env=env,
        )
        processes.append(agent)

        webbrowser.open(f"{URL}/#admin={admin_key}")
        print("NetSentinel is running. The dashboard opened in your browser.")
        print("Press Ctrl+C here to stop the server and agent.")
        while True:
            if server.poll() is not None:
                raise RuntimeError("The server stopped unexpectedly.")
            if agent.poll() is not None:
                raise RuntimeError("The agent stopped unexpectedly.")
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping NetSentinel...")
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
        for process in reversed(processes):
            if process.poll() is None:
                process.wait(timeout=5)
        lock_file.close()


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Error: {error}")
        sys.exit(1)
