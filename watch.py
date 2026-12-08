#!/usr/bin/env python3
"""Forwarder for the GitLab account-takeover / CI-OIDC-theft lab.

Reads three sources it only reads from and ships normalized events to the Wazuh manager
over syslog/UDP:
  * the mail catcher's API  - password-reset delivery (the CVE-2023-7028 signal)
  * OpenBao's audit log      - every OIDC login, secret read, and trust/policy change
  * GitLab's request log      - admin sign-in and admin email change (the takeover)

It also numbers a heartbeat, debounces a feed going down (its tail process dies), and
notices when the audit log is truncated in place (tamper). The classification lives in
parse.py and is tested offline; this file is the I/O loop only.

A note on "reads from": the forwarder reaches the two container logs with `podman exec
tail -F`, which is root inside those containers and could in principle write them. It never
does - it only tails - but the honest statement is that the containment here is by
convention, not by capability. See README.

Environment (see .forwarder.env): WAZUH_HOST, WAZUH_PORT, SYSLOG_HOST, GL_CTR, BAO_CTR,
RUNNER_CTR, MAIL_API, GL_LOG, BAO_LOG, STATE_DIR, ADMIN_USERS, HEARTBEAT, RUNNER_IP,
GAP_REMIND (seconds between repeat feed-down reminders, default 300).
"""
import json
import os
import queue
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request

import parse

STOP = threading.Event()


def env(k, d=""):
    return os.environ.get(k, d)


def log(*a):
    print(*a, flush=True)


def runner_ip():
    ip = env("RUNNER_IP")
    if ip:
        return ip
    ctr = env("RUNNER_CTR", "iamlab-gitlab-runner")
    try:
        out = subprocess.check_output(
            ["podman", "inspect", ctr, "--format",
             "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"],
            text=True, timeout=10).strip()
        return out or "-"
    except Exception as e:
        log(f"runner_ip: {e}")
        return "-"


def tail_feed(q, feed, ctr, path):
    """podman exec <ctr> tail -n0 -F <path>: only new lines, follow across rotation.
    Puts ('line', feed, raw) per line and ('gap', feed, reason) if the reader dies.
    Lines written while the reader is down are not recovered (tail -n0); the gap event is
    the visible marker that a window was missed."""
    while not STOP.is_set():
        p = None
        try:
            p = subprocess.Popen(["podman", "exec", ctr, "tail", "-n", "0", "-F", path],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            first = True
            for line in p.stdout:
                if STOP.is_set():
                    break
                if first:
                    q.put(("feed-ok", feed, None))  # only once we are actually reading
                    first = False
                q.put(("line", feed, line.rstrip("\n")))
            rc = p.poll()
            if not STOP.is_set():
                q.put(("gap", feed, f"tail-exited;rc={rc}"))
        except Exception as e:
            if not STOP.is_set():
                q.put(("gap", feed, f"tail-error;{type(e).__name__}"))
        finally:
            if p and p.poll() is None:
                p.terminate()
        if STOP.is_set():
            break
        time.sleep(3)  # feed dropped; wait, then reattach


def poll_mail(q, api, seen, seen_lock, state_file):
    url = api.rstrip("/") + "/api/v1/messages?limit=50"
    ok = False
    while not STOP.is_set():
        try:
            with urllib.request.urlopen(url, timeout=6) as r:
                data = json.load(r)
            for m in reversed(data.get("messages", []) or []):
                mid = m.get("ID")
                if not mid:
                    continue
                with seen_lock:
                    if mid in seen:
                        continue
                    seen[mid] = None
                q.put(("mail", "mail", m))
            if not ok:
                q.put(("feed-ok", "mail", None))
                ok = True
            _save_seen(state_file, seen, seen_lock)
        except Exception as e:
            ok = False
            q.put(("gap", "mail", f"poll-error;{type(e).__name__}"))
        STOP.wait(3)


def watch_tamper(q, ctr, path):
    """In-place truncation of the audit log is tamper. A rotation (inode changes) or a
    container recreate (file replaced) is not - it is reported as 'rotated', not tamper, so
    a restart does not cry wolf."""
    last_size = None
    last_ino = None
    while not STOP.is_set():
        try:
            out = subprocess.check_output(["podman", "exec", ctr, "stat", "-c", "%i %s", path],
                                          text=True, timeout=8).strip().split()
            ino, size = out[0], int(out[1])
            if last_ino is not None and ino != last_ino:
                q.put(("rotated", "bao", f"old_ino={last_ino};new_ino={ino}"))
            elif last_size is not None and ino == last_ino and size < last_size:
                q.put(("tamper", "bao", f"ino={ino};was={last_size};now={size}"))
            last_ino, last_size = ino, size
        except Exception:
            pass
        STOP.wait(10)


def _save_seen(state_file, seen, lock):
    try:
        with lock:
            ids = list(seen)[-3000:]
            # also bound the in-memory set so a long run does not grow without limit
            if len(seen) > 6000:
                for k in list(seen)[:-3000]:
                    del seen[k]
        tmp = state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"mail_seen": ids}, f)
        os.replace(tmp, state_file)
    except OSError as e:
        log(f"state: {e}")


def main():
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    host = env("SYSLOG_HOST", "fedora")
    wazuh = (env("WAZUH_HOST", "127.0.0.1"), int(env("WAZUH_PORT", "514")))
    admins = set(filter(None, env("ADMIN_USERS", "root|opsadmin").split("|")))
    state_dir = env("STATE_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "state"))
    os.makedirs(state_dir, exist_ok=True)
    state_file = os.path.join(state_dir, "watch_state.json")
    remind = int(env("GAP_REMIND", "300"))
    rip = runner_ip()
    log(f"watch up: runner_ip={rip} wazuh={wazuh[0]}:{wazuh[1]} admins={sorted(admins)}")

    seen = {}
    seen_lock = threading.Lock()
    try:
        with open(state_file) as f:
            for mid in json.load(f).get("mail_seen", []):
                seen[mid] = None
    except Exception:
        pass

    q = queue.Queue()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def send(event, path, remote, detail, src="gitlabato"):
        line = parse.fmt_line(event, path, remote, detail, host=host, src=src)
        try:
            sock.sendto(line.encode(), wazuh)
        except OSError as e:
            log(f"send: {e}")
        log(f"heartbeat {detail}" if event == "heartbeat" else line)
        return line

    # a start marker makes the blind window after any restart visible in the SIEM.
    send("forwarder-start", "-", "-", f"pid={os.getpid()};runner={rip}")

    threads = [
        threading.Thread(target=tail_feed, args=(q, "bao", env("BAO_CTR", "iamlab-gitlab-vault"), env("BAO_LOG", "/openbao/logs/audit.log")), daemon=True),
        threading.Thread(target=tail_feed, args=(q, "gitlab", env("GL_CTR", "iamlab-gitlab"), env("GL_LOG", "/var/log/gitlab/gitlab-rails/production_json.log")), daemon=True),
        threading.Thread(target=poll_mail, args=(q, env("MAIL_API", "http://127.0.0.1:18094"), seen, seen_lock, state_file), daemon=True),
        threading.Thread(target=watch_tamper, args=(q, env("BAO_CTR", "iamlab-gitlab-vault"), env("BAO_LOG", "/openbao/logs/audit.log")), daemon=True),
    ]
    for t in threads:
        t.start()

    every = int(env("HEARTBEAT", "60"))
    beat = {"seq": 0, "next": time.time() + every}
    feeds_up = set()
    down = {}          # feed -> last time we announced it down (for debounced reminders)
    rip_next = time.time() + 120

    while not STOP.is_set():
        try:
            kind, feed, payload = q.get(timeout=0.5)
        except queue.Empty:
            kind = None
        try:
            if kind == "line":
                d = parse.parse_json_line(payload)
                ev = (parse.classify_bao(d, rip) if feed == "bao" else parse.classify_gitlab(d, admins)) if d else None
                if ev:
                    send(*ev)
            elif kind == "mail":
                ev = parse.classify_mail(payload)
                if ev:
                    send(*ev)
            elif kind == "feed-ok":
                if feed in down:
                    del down[feed]
                    send("feed-restored", feed, "-", f"feed={feed}")
                if feed not in feeds_up:
                    feeds_up.add(feed)
                    log(f"feed {feed} attached")
            elif kind == "gap":
                feeds_up.discard(feed)
                now = time.time()
                if feed not in down:                       # down transition: announce once
                    down[feed] = now
                    send("feed-gap", feed, "-", f"feed={feed};{payload}")
                elif now - down[feed] >= remind:           # then only remind every GAP_REMIND
                    down[feed] = now
                    send("feed-gap", feed, "-", f"feed={feed};down_for={int(now - down[feed])}s;{payload}")
            elif kind == "tamper":
                send("tamper", "audit", "-", payload)
            elif kind == "rotated":
                log(f"audit log rotated: {payload}")       # expected on restart; not an alert
        except Exception as e:
            send("parse-error", feed or "-", "-", f"err={type(e).__name__}")
        now = time.time()
        if now >= rip_next:                                # the runner's address can change on restart
            rip_next = now + 120
            new = runner_ip()
            if new != "-" and new != rip:
                log(f"runner_ip changed {rip} -> {new}")
                rip = new
        if now >= beat["next"]:
            beat["seq"] += 1
            beat["next"] = now + every
            up = ",".join(sorted(feeds_up)) or "none"
            dn = ",".join(sorted(down)) or "none"
            send("heartbeat", "-", "-", f"seq={beat['seq']};feeds={up};down={dn}")

    STOP.set()
    log("watch stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
