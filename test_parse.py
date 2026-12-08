"""Offline tests for parse.py. Every classification decision the forwarder makes is a pure
function here, so it can be tested without GitLab, OpenBao or the manager running."""
import unittest

import parse

RUNNER = "runner-addr"
OTHER = "other-addr"


def login(role, remote, ok=True, data_error=False):
    resp = {"mount_type": "jwt", "data": {}}
    if ok:
        resp["auth"] = {"client_token": "s.xxx", "metadata": {"role": role}}
    else:
        if data_error:
            resp["data"] = {"error": "hmac-sha256:deadbeef"}
    return {"type": "response", "request": {"path": "auth/jwt/login", "data": {"role": role},
            "remote_address": remote}, "response": resp}


def secret(path="secret/data/ci/pushwatch", remote=RUNNER, ok=True, op="read"):
    resp = {"mount_type": "kv", "data": {}}
    if not ok:
        resp["data"] = {"error": "hmac-sha256:x"}
    return {"type": "response", "request": {"path": path, "operation": op, "data": {}, "remote_address": remote},
            "response": resp}


class Mail(unittest.TestCase):
    def test_two_recipients_is_the_cve(self):
        ev = parse.classify_mail({"Subject": "Reset password instructions",
                                  "To": [{"Address": "opsadmin@lab.local"}, {"Address": "attacker@evil.lab"}]})
        self.assertEqual(ev[0], "reset-multi")
        self.assertIn("recipients=2", ev[3])
        self.assertIn("attacker@evil.lab", ev[3])

    def test_one_recipient_is_control(self):
        ev = parse.classify_mail({"Subject": "Reset password instructions",
                                  "To": [{"Address": "opsadmin@lab.local"}]})
        self.assertEqual(ev[0], "reset-request")
        self.assertIn("recipients=1", ev[3])

    def test_three_recipients_still_multi(self):
        ev = parse.classify_mail({"Subject": "Reset password instructions",
                                  "To": [{"Address": "a@x"}, {"Address": "b@x"}, {"Address": "c@x"}]})
        self.assertEqual(ev[0], "reset-multi")
        self.assertIn("recipients=3", ev[3])

    def test_non_reset_subject_ignored(self):
        self.assertIsNone(parse.classify_mail({"Subject": "Pipeline passed", "To": [{"Address": "a@x"}, {"Address": "b@x"}]}))

    def test_no_recipients(self):
        ev = parse.classify_mail({"Subject": "Reset password instructions", "To": []})
        self.assertEqual(ev[0], "reset-request")


class Bao(unittest.TestCase):
    def test_bound_login_from_runner_is_normal(self):
        ev = parse.classify_bao(login("ci-bound", RUNNER), RUNNER)
        self.assertEqual(ev[0], "oidc-login")
        self.assertIn("result=ok", ev[3])

    def test_bound_login_from_elsewhere_is_replay(self):
        ev = parse.classify_bao(login("ci-bound", OTHER), RUNNER)
        self.assertEqual(ev[0], "oidc-replay")

    def test_loose_role_is_crossproject(self):
        ev = parse.classify_bao(login("ci-loose", RUNNER), RUNNER)
        self.assertEqual(ev[0], "oidc-crossproject")

    def test_loose_role_from_elsewhere_still_crossproject(self):
        ev = parse.classify_bao(login("ci-loose", OTHER), RUNNER)
        self.assertEqual(ev[0], "oidc-crossproject")

    def test_failed_login_no_auth_is_denied(self):
        ev = parse.classify_bao(login("ci-bound", OTHER, ok=False), RUNNER)
        self.assertEqual(ev[0], "oidc-login")
        self.assertIn("result=denied", ev[3])

    def test_failed_login_data_error_is_denied(self):
        ev = parse.classify_bao(login("ci-bound", RUNNER, ok=False, data_error=True), RUNNER)
        self.assertIn("result=denied", ev[3])

    def test_forged_does_not_look_like_replay(self):
        # a forged token from a non-runner source fails validation: it must be denied, not replay
        ev = parse.classify_bao(login("ci-bound", OTHER, ok=False, data_error=True), RUNNER)
        self.assertEqual(ev[0], "oidc-login")
        self.assertNotEqual(ev[0], "oidc-replay")

    def test_secret_read(self):
        ev = parse.classify_bao(secret(), RUNNER)
        self.assertEqual(ev[0], "secret-read")
        self.assertIn("kv=ci/pushwatch", ev[3])

    def test_secret_read_failed_ignored(self):
        self.assertIsNone(parse.classify_bao(secret(ok=False), RUNNER))

    def test_any_kv_read_is_a_disclosure(self):
        # broadened: reading a different secret (the decoy, or a pivot target) also fires,
        # so the chain alert is not blind to a read off the one hardcoded path
        ev = parse.classify_bao(secret(path="secret/data/ops/master"), RUNNER)
        self.assertEqual(ev[0], "secret-read")
        self.assertIn("kv=ops/master", ev[3])

    def test_secret_write_is_not_a_read(self):
        self.assertIsNone(parse.classify_bao(secret(op="create"), RUNNER))

    def test_secret_metadata_not_a_disclosure(self):
        self.assertIsNone(parse.classify_bao(secret(path="secret/metadata/ci/pushwatch"), RUNNER))

    def test_off_runner_bound_login_labelled_off_runner(self):
        ev = parse.classify_bao(login("ci-bound", OTHER), RUNNER)
        self.assertEqual(ev[0], "oidc-replay")
        self.assertIn("off-runner-source", ev[3])

    def test_request_entries_ignored(self):
        e = login("ci-bound", RUNNER)
        e["type"] = "request"
        self.assertIsNone(parse.classify_bao(e, RUNNER))

    def test_unrelated_path_ignored(self):
        e = {"type": "response", "request": {"path": "sys/health", "data": {}, "remote_address": RUNNER},
             "response": {"data": {}}}
        self.assertIsNone(parse.classify_bao(e, RUNNER))


class GitLab(unittest.TestCase):
    ADMINS = {"root", "opsadmin"}

    def test_admin_signin_302(self):
        ev = parse.classify_gitlab({"controller": "SessionsController", "action": "create",
                                    "status": 302, "meta.user": "opsadmin", "meta.remote_ip": "10.0.0.3"}, self.ADMINS)
        self.assertEqual(ev[0], "admin-signin")
        self.assertEqual(ev[1], "opsadmin")

    def test_failed_signin_200_ignored(self):
        self.assertIsNone(parse.classify_gitlab({"controller": "SessionsController", "action": "create",
                                                 "status": 200, "meta.user": "opsadmin"}, self.ADMINS))

    def test_non_admin_signin_ignored(self):
        self.assertIsNone(parse.classify_gitlab({"controller": "SessionsController", "action": "create",
                                                 "status": 302, "meta.user": "bob"}, self.ADMINS))

    def test_email_change(self):
        ev = parse.classify_gitlab({"controller": "Profiles::EmailsController", "action": "update",
                                    "meta.user": "opsadmin"}, self.ADMINS)
        self.assertEqual(ev[0], "admin-email-change")

    def test_other_request_ignored(self):
        self.assertIsNone(parse.classify_gitlab({"controller": "ProjectsController", "action": "show",
                                                 "status": 200}, self.ADMINS))


class Wire(unittest.TestCase):
    def test_sani_drops_spaces_and_unsafe(self):
        self.assertEqual(parse.sani("a b\tc"), "abc")
        self.assertNotIn(" ", parse.sani("role=x; drop table"))

    def test_sani_never_empty(self):
        self.assertEqual(parse.sani(""), "-")
        self.assertEqual(parse.sani("   "), "-")

    def test_sani_truncates(self):
        self.assertLessEqual(len(parse.sani("x" * 500, 80)), 80)

    def test_fmt_line_shape(self):
        line = parse.fmt_line("reset-multi", "opsadmin@lab.local", "multiple", "recipients=2;to=a|b", host="fedora")
        self.assertIn("nhilab: src=gitlabato", line)
        self.assertIn("event=reset-multi", line)
        self.assertIn("path=opsadmin@lab.local", line)
        self.assertIn("from=recipients=2;to=a|b", line)
        # the from field must never contain a space (the decoder reads \S+)
        frm = line.split("from=", 1)[1]
        self.assertNotIn(" ", frm)

    def test_fmt_line_prefixes_pri_and_tag(self):
        self.assertTrue(parse.fmt_line("heartbeat", "-", "-", "seq=1").startswith("<14>"))


if __name__ == "__main__":
    unittest.main()
