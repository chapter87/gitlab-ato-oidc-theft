"""Pure parsers for the GitLab account-takeover / CI-OIDC-theft forwarder.

Every function here is a pure function of its input: given one mail message, one OpenBao
audit entry, or one GitLab log line, it returns a normalized event tuple (event, path,
remote, detail) or None. The forwarder (watch.py) does the I/O and the correlation; the
counting-vs-SIEM boundary the series keeps is that these decisions are made here and tested
offline, not inferred by a rule in the manager.

The wire line is the series' shared five-field key=value shape, decoded on the manager by
the program_name=nhilab base decoder:

    <14>MMM DD HH:MM:SS <host> nhilab: src=gitlabato event=<e> path=<p> remote=<r> from=<k=v;...>

`from` packs the event's detail with no spaces (fields ';'-separated, list items '|').
"""
import json
import time

_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:_-@/")


def sani(value, limit=180, extra=""):
    """Keep a safe printable subset, drop whitespace, truncate. Never returns empty."""
    ok = _SAFE | set(extra)
    out = []
    for ch in str(value):
        if ch in ok:
            out.append(ch)
        elif ch.isspace():
            continue
        else:
            out.append("_")
    return ("".join(out))[:limit] or "-"


def stamp(now=None):
    return time.strftime("%b %d %H:%M:%S", time.localtime(now))


def fmt_line(event, path, remote, detail, host="fedora", src="gitlabato", now=None):
    return (f"<14>{stamp(now)} {sani(host, 48)} nhilab: src={sani(src, 24)} "
            f"event={sani(event, 32)} path={sani(path, 80)} "
            f"remote={sani(remote, 64)} from={sani(detail, 180, '=;|,')}")


# --- GitLab mail (observed at the catcher): the CVE-2023-7028 signal --------------------
def classify_mail(msg):
    """A password-reset message delivered to more than one address is the CVE: the victim's
    reset link went to a second mailbox. One recipient is the ordinary control."""
    if not isinstance(msg, dict):
        return None
    subj = str(msg.get("Subject") or "")
    if not subj.startswith("Reset password instructions"):
        return None
    tos = [str(t.get("Address") or "") for t in (msg.get("To") or [])
           if isinstance(t, dict) and t.get("Address")]
    n = len(tos)
    primary = tos[0] if tos else "-"
    if n > 1:
        return ("reset-multi", primary, "multiple", f"recipients={n};to={'|'.join(tos)}")
    return ("reset-request", primary, "-", f"recipients=1;to={primary}")


# --- OpenBao audit log: the OIDC half ---------------------------------------------------
def classify_bao(entry, runner_ip):
    """Classify one OpenBao audit *response* entry. runner_ip is the CI runner's container
    address.

    Three OIDC outcomes:
      * a project-and-ref-bound login from the runner is the normal pipeline;
      * the same bound login seen from any other address is a CI token used *off the runner*
        (someone took it out of its pipeline). This is an identity check on the source
        address, not cryptographic replay prevention: OpenBao's JWT backend has no
        single-use jti, so it cannot tell first use from reuse. The signal is "a bound token
        turned up where the pipeline is not", which is what a stolen token looks like;
      * any accepted login against the issuer-only role (`ci-loose`) is the misbinding. That
        role still enforces the GitLab-JWKS signature, the issuer, and the audience; the one
        check it drops versus `ci-bound` is project_path+ref. So it accepts *any project's*
        token for this GitLab and audience - not literally any token.

    On a failed login OpenBao writes response.data.error and no auth block. That error text
    is HMAC'd in the audit log, so we cannot *read* why it failed; we *choose* to collapse
    every failure into one `denied` signal rather than fingerprint the hashes."""
    if not isinstance(entry, dict) or entry.get("type") != "response":
        return None
    req = entry.get("request")
    if not isinstance(req, dict):
        return None
    path = req.get("path") or ""
    op = req.get("operation") or ""
    err = entry.get("error") or ""
    remote = req.get("remote_address") or "-"
    data = req.get("data") if isinstance(req.get("data"), dict) else {}
    resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
    rdata = resp.get("data") if isinstance(resp.get("data"), dict) else {}
    if path == "auth/jwt/login":
        role = data.get("role") or "?"
        auth = resp.get("auth")
        if (not auth) or rdata.get("error"):
            return ("oidc-login", str(role), remote, f"role={role};result=denied")
        if role == "ci-loose":
            return ("oidc-crossproject", str(role), remote, f"role={role};result=ok;note=issuer-only-role-accepted")
        if role == "ci-bound" and remote != runner_ip:
            return ("oidc-replay", str(role), remote, f"role={role};result=ok;runner={runner_ip};reason=off-runner-source")
        return ("oidc-login", str(role), remote, f"role={role};result=ok")
    # Any successful KV read by a federated token is a secret disclosure; the chain alert
    # keys off the read, not off one hardcoded path, so a pivot to a different secret is not
    # a blind spot.
    if path.startswith("secret/data/") and op == "read":
        if err or rdata.get("error"):
            return None  # a denied read is not a disclosure
        kv = path[len("secret/data/"):] or "-"
        return ("secret-read", path, remote, f"kv={kv};result=ok")
    return None


# --- GitLab request log: the takeover signals -------------------------------------------
def _field(d, *names):
    for n in names:
        if d.get(n) not in (None, ""):
            return d.get(n)
    return None


def classify_gitlab(d, admins=None):
    """Classify one production_json.log line. A successful admin sign-in (302 on the
    session create) is the middle of the takeover; an admin's own email being changed is
    the lock-out step.

    This reads the *request* log, so it sees the interactive web sign-in. A takeover driven
    by a personal access token, the API, git-over-SSH, or the admin-UI reset-link (which
    sends no mail and renders the link in-page) does not hit SessionsController and is not
    anchored here - that needs GitLab's audit_json.log, which this lab does not ship. See
    README."""
    if not isinstance(d, dict):
        return None
    ctrl = d.get("controller")
    ctrl = ctrl if isinstance(ctrl, str) else ""
    act = d.get("action")
    user = _field(d, "meta.user", "username")
    remote = _field(d, "meta.remote_ip", "remote_ip") or "-"
    status = d.get("status")
    if ctrl == "SessionsController" and act == "create" and status in (302, "302"):
        if user and (not admins or user in admins):
            return ("admin-signin", str(user), str(remote), "status=302")
    if ctrl and act == "update" and ("Email" in ctrl or ctrl == "ProfilesController"):
        return ("admin-email-change", str(user or "?"), str(remote), f"ctrl={ctrl};act={act}")
    return None


def parse_json_line(line):
    try:
        return json.loads(line)
    except Exception:
        return None
