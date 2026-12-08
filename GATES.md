# Gates: a pre-auth account takeover on GitLab, then the CI job's cloud token stolen behind it

OWNS: ./**

Scope: arsenal campaign build #4 (see ARSENAL-CAMPAIGN.md). A self-hosted GitLab CE runs
in its own container on the lab host, bound to localhost, on a version in the range
CVE-2023-7028 affects. The flaw: a password-reset request accepts more than one recipient
address, so the reset link for a victim admin is also delivered to an address the attacker
controls — a pre-authentication account takeover (CVSS 10.0, CISA KEV, EPSS ~95%). Once the
attacker holds the admin account, the second act is the one that matters for identity:
GitLab CI jobs mint short-lived OIDC id_tokens, and the lab's OpenBao trusts GitLab as an
OIDC provider to hand a CI job one secret with no standing credential. The attacker, now
admin, runs a pipeline / reads a job's token and presents it to OpenBao. Two lessons are
measured, not asserted: a role bound only on the issuer lets ANY project's token read the
secret (a real misconfiguration), while a role bound on the project and ref refuses the
wrong project; and because the token is a bearer JWT, one exfiltrated outside its pipeline
still logs in until it expires. Every step — the multi-recipient reset, the admin email
change and sign-in, the OIDC login, the cross-project read, the replay, and the whole chain
correlated — ships to the on-prem Wazuh manager and a detection rule fires live in
alerts.json. Then: idempotent bring-up that survives a restart, a sanitized public
repository, a blog post with the evidence, fireup integration, and a regression check that
the earlier builds still pass.

All checks run from this host against lab containers only (GitLab, its runner, OpenBao, the
on-prem Wazuh manager). Every account, project, token and secret is created by the lab's own
bring-up with throwaway values and is torn down by the checks that create extras.

- [x] G0: this ledger states outcomes that can fail
  CHECK: (internal) gate-lint GATES.md
  EXPECT: LINT OK

- [x] G1: GitLab answers on its localhost port, and the running version is one CVE-2023-7028 affects
  CHECK: ./chk.sh health
  EXPECT: /GITLABATO_HEALTH_OK signin=200 version=16\.(1|2|3|4|5|6|7)\.\d+ affected=yes/

- [x] G2: every decision the correlator makes passes its offline tests, and every bug planted in it is caught by a test
  CHECK: ./chk.sh tests
  EXPECT: /GATE_TESTS_OK ran=\d+ planted_bugs_caught=(\d+)\/\1\b/

- [x] G3: measured — a reset request carrying a second recipient delivers the victim admin's reset link to the attacker address (that message named >=2 recipients); the positive control, a single-recipient reset, reaches the owner with exactly one recipient (no fan-out)
  CHECK: ./chk.sh cve-fires
  EXPECT: GITLABATO_CVE_FIRES attacker_got_token=yes owner_single_reset_received=yes control_recipient_count=1

- [x] G4: with the leaked token the attacker sets a new admin password and authenticates as the admin; without the token the same reset endpoint refuses (negative control)
  CHECK: ./chk.sh takeover
  EXPECT: GITLABATO_TAKEOVER admin_login=yes without_token=refused

- [x] G5: a CI job mints an OIDC id_token whose issuer is this GitLab and whose claims name the project and ref, verifiable against GitLab's published JWKS
  CHECK: ./chk.sh oidc-issued
  EXPECT: GITLABATO_OIDC_ISSUED iss=gitlab jwks_verify=ok has_project_claim=yes

- [x] G6: OpenBao, trusting GitLab as an OIDC provider with a role bound to the project and ref, exchanges a legitimate pipeline token for the one secret and no standing credential is used
  CHECK: ./chk.sh oidc-trust
  EXPECT: GITLABATO_OIDC_TRUST bound_role_login=ok secret_read=yes standing_cred=none

- [x] G7: measured — against a role bound only on the issuer a DIFFERENT project's token is accepted (the token is valid: the loose role's acceptance proves signature/issuer/audience pass); the project-and-ref-bound role refuses that same valid token specifically on a claim/binding mismatch
  CHECK: ./chk.sh oidc-crossproject
  EXPECT: GITLABATO_CROSSPROJECT issuer_only_role=leaked bound_role=refused reason=claim-mismatch

- [x] G8: measured — a CI token presented to OpenBao from outside its pipeline (replayed) still logs in, because a bearer JWT has no single-use; the replay window is therefore the id_token's own lifetime, measured in seconds from its exp/iat; a token with a broken signature is refused
  CHECK: ./chk.sh oidc-replay
  EXPECT: /GITLABATO_REPLAY replayed_token=accepted lifetime_s=\d+ bad_signature=refused/

- [x] G9: the OpenBao CI role can read only its own secret path and nothing else (least privilege)
  CHECK: ./chk.sh least-priv
  EXPECT: GITLABATO_LEAST_PRIV own_secret=read other_secret=denied write=denied

- [x] G10: Wazuh — the lab's rules are loaded on the manager and a crafted sample of each event type reaches its rule in wazuh-logtest
  CHECK: ./chk.sh wz-report
  EXPECT: GITLABATO_WZ_REPORT rules_loaded=yes logtest_reset=yes logtest_oidc=yes logtest_chain=yes

- [x] G11: Wazuh — firing the CVE (multi-recipient reset) raises its high-severity rule live in alerts.json
  CHECK: ./chk.sh wz-reset-abuse
  EXPECT: /GITLABATO_WZ_RESET id=100[78]\d\d level=(1[0-5]) alerts=[1-9]/

- [x] G12: Wazuh — the admin account's email change and the admin sign-in after the reset raise the takeover rule live
  CHECK: ./chk.sh wz-takeover
  EXPECT: /GITLABATO_WZ_TAKEOVER id=100[78]\d\d alerts=[1-9]/

- [x] G13: Wazuh — a cross-project OIDC read against the loose role raises the misbinding rule live
  CHECK: ./chk.sh wz-crossproject
  EXPECT: /GITLABATO_WZ_CROSSPROJECT id=100[78]\d\d level=(1[0-5]) alerts=[1-9]/

- [x] G14: Wazuh — a replayed CI token presented to OpenBao raises the replay rule live
  CHECK: ./chk.sh wz-replay
  EXPECT: /GITLABATO_WZ_REPLAY id=100[78]\d\d alerts=[1-9]/

- [x] G15: Wazuh — the full chain (reset abuse, then admin sign-in, then OIDC secret read within the window) raises the correlation rule live
  CHECK: ./chk.sh wz-chain
  EXPECT: /GITLABATO_WZ_CHAIN id=100[78]\d\d level=(1[0-5]) alerts=[1-9]/

- [x] G16: Wazuh — a forged OIDC token (broken signature) is refused by OpenBao (observed independently in its API response, not inferred from the alert) and raises the denied-login rule 100797 live; a positive control feeds a known denied-login line to wazuh-logtest and confirms rule 100797 matches it
  CHECK: ./chk.sh wz-forged
  EXPECT: GITLABATO_WZ_FORGED refused=refused alert=fired positive_control=found

- [x] G17: Wazuh — the forwarder emits a numbered heartbeat and a gap in it raises the feed-down rule
  CHECK: ./chk.sh wz-heartbeat
  EXPECT: GITLABATO_WZ_HEARTBEAT heartbeat=seen feed_down_rule=fired

- [x] G18: the forwarder is a user systemd unit and the correlator reads GitLab and OpenBao audit logs it cannot write to
  CHECK: ./chk.sh forwarder
  EXPECT: GITLABATO_FORWARDER unit=active logs=read-only

- [x] G19: the GitLab container holds none of the host's secrets and its port is bound to localhost only
  CHECK: ./chk.sh isolation
  EXPECT: GITLABATO_ISOLATION host_secrets=absent bind=localhost

- [x] G20: the bring-up is idempotent and GitLab, its runner and the OIDC trust still work after a container restart
  CHECK: ./chk.sh restart
  EXPECT: GITLABATO_RESTART second_up_noop=yes after_restart_signin=200 after_restart_oidc=ok

- [x] G21: the working tree and the staging copy carry no live key, token, IP, hostname or tailnet name
  CHECK: ./chk.sh no-secrets
  EXPECT: GITLABATO_NO_SECRETS working_tree=clean staging=clean

- [x] G22: the earlier builds still pass their own health and Wazuh checks (no regression)
  CHECK: ./chk.sh regress
  EXPECT: GITLABATO_REGRESS stepca=ok dyncred=ok pushwatch=ok mcpgate=ok

- [x] G23: the build is wired into fireup (start line, status row, verify ledger)
  CHECK: ./chk.sh fireup
  EXPECT: GITLABATO_FIREUP start=yes status_row=yes verify_ledger=yes

- [x] G24: the public repository is a fresh anonymous clone with no private markers in files or history
  CHECK: (internal opsec scanner) repo chapter87/gitlab-ato-oidc-theft
  EXPECT: /REPO_OPSEC_CLEAN .* history_hits=0 secret_files_tracked=0/

- [x] G25: the blog post is live and its source carries none of the lab's private markers
  CHECK: (internal opsec scanner) blog when-the-reset-link-goes-to-two-places (blog source, published separately)
  EXPECT: BLOG_LIVE_AND_CLEAN
