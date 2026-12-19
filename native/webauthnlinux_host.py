#!/usr/bin/env python3

import sys
import json
import struct
import os
import subprocess
import hashlib
import base64
import select
import signal
import stat
import tempfile
import time

# Configuration
# The master key is protected by the user's file permissions. The fingerprint
# check gates when it is returned, not how it is stored.
CONFIG_DIR = os.path.expanduser("~/.config/webauthnlinux")
KEY_FILE = os.path.join(CONFIG_DIR, "master.key")
FPRINTD_VERIFY = "/usr/bin/fprintd-verify"
VERIFY_TIMEOUT = 60  # seconds

def get_message():
    """Read a message from stdin (length-prefixed JSON)."""
    raw_length = sys.stdin.buffer.read(4)
    if len(raw_length) == 0:
        return None
    message_length = struct.unpack('@I', raw_length)[0]
    message = sys.stdin.buffer.read(message_length).decode('utf-8')
    return json.loads(message)

def send_message(message_content):
    """Send a message to stdout (length-prefixed JSON)."""
    encoded_content = json.dumps(message_content).encode('utf-8')
    encoded_length = struct.pack('@I', len(encoded_content))
    sys.stdout.buffer.write(encoded_length)
    sys.stdout.buffer.write(encoded_content)
    sys.stdout.buffer.flush()

def write_key(fd, key):
    """Write the key to an open file descriptor and make sure it is on disk."""
    with os.fdopen(fd, "wb") as f:
        f.write(key)
        f.flush()
        os.fsync(f.fileno())

def ensure_private_mode(path, mode):
    """Set permissions, tolerating filesystems that do not support chmod."""
    try:
        os.chmod(path, mode)
    except OSError:
        # If chmod is unsupported, the existing mode must already be private
        if stat.S_IMODE(os.stat(path).st_mode) & 0o077:
            raise

def ensure_master_key():
    """Ensure the master key exists securely."""
    os.makedirs(CONFIG_DIR, mode=0o700, exist_ok=True)
    # Fix permissions of directories left behind by older versions
    ensure_private_mode(CONFIG_DIR, 0o700)

    # An empty file is left over from an interrupted first start. Nothing was
    # encrypted with it, so it can be replaced
    if os.path.exists(KEY_FILE) and os.path.getsize(KEY_FILE) == 0:
        os.remove(KEY_FILE)

    if os.path.exists(KEY_FILE):
        ensure_private_mode(KEY_FILE, 0o600)

    if not os.path.exists(KEY_FILE):
        # mkstemp creates the file readable by us only. Linking makes the complete
        # key appear at once and never overwrites one another process created
        key = os.urandom(32)
        fd, temp_file = tempfile.mkstemp(dir=CONFIG_DIR)
        try:
            write_key(fd, key)
            os.link(temp_file, KEY_FILE)
        except FileExistsError:
            pass
        except OSError:
            # The file system has no hard links: create the file directly instead
            try:
                write_key(os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), key)
            except FileExistsError:
                pass
        finally:
            os.unlink(temp_file)

    with open(KEY_FILE, "rb") as f:
        key = f.read()

    if len(key) != 32:
        raise ValueError("Master key file is corrupted")

    return key.hex()

def browser_gone():
    """True once the browser has closed our stdin, e.g. because the window was closed."""
    poller = select.poll()
    poller.register(sys.stdin.fileno(), select.POLLIN)
    for _, event in poller.poll(0):
        if event & (select.POLLHUP | select.POLLERR):
            return True
        if event & select.POLLIN:
            # Nothing else is sent while we wait, so readable means end of file.
            # Peek without consuming in case a message did arrive.
            return not sys.stdin.buffer.peek(1)
    return False

def run_verify():
    """Run fprintd-verify, and stop it as soon as nobody waits for the result.

    A forgotten fprintd-verify keeps the reader claimed for the next request.
    """
    process = subprocess.Popen(
        [FPRINTD_VERIFY, '-f', 'any'],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    deadline = time.monotonic() + VERIFY_TIMEOUT
    try:
        while True:
            try:
                stdout, stderr = process.communicate(timeout=0.2)
                return process.returncode, stdout, stderr
            except subprocess.TimeoutExpired:
                if browser_gone() or time.monotonic() > deadline:
                    return None, "", "Cancelled or timed out"
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()

def verify_fingerprint():
    """Invoke fprintd-verify to check user identity."""
    try:
        # We use 'fprintd-verify' which interactively asks for a swipe.
        # Ideally, we should check for specific user output.
        # For simplicity, we assume exit code 0 is success.

        # NOTE: fprintd-verify usually writes to stdout/stderr.
        # Since we are communicating over stdin/stdout with the browser,
        # we MUST capture or redirect subprocess IO to avoid corrupting the stream.
        returncode, stdout, stderr = run_verify()

        # Check for success string usually present in fprintd output
        if returncode == 0 and ("verify-match" in stdout or "verify-match" in stderr):
            return True, "Verified"
        else:
            return False, f"Failed: {stderr or stdout}"

    except FileNotFoundError:
        return False, "fprintd-verify not found. Install fprintd?"
    except Exception as e:
        return False, str(e)

def main():
    # Unwind on termination, so that run_verify() can stop its child
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

    while True:
        try:
            message = get_message()
            if not message:
                break

            msg_type = message.get('type')

            if msg_type == 'unlock':
                # Trigger Fingerprint
                success, reason = verify_fingerprint()

                if success:
                    key = ensure_master_key()
                    send_message({"status": "success", "key": key})
                else:
                    send_message({"status": "error", "message": reason})

            elif msg_type == 'ping':
                send_message({"status": "pong", "version": "1.0.0"})

            else:
                send_message({"status": "error", "message": "Unknown command"})

        except Exception as e:
            send_message({"status": "error", "message": str(e)})

if __name__ == '__main__':
    main()
