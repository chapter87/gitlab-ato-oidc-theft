# GitLab account takeover, then the CI job's cloud token

A small, self-contained lab that runs a real pre-authentication account takeover against a
self-hosted GitLab, and then does the thing that actually matters for identity: it uses a
CI job's short-lived OIDC token to reach a secret in a cloud secrets engine. Every step is
detected on an on-prem Wazuh manager.

This is a defender's lab. It stands up throwaway accounts on throwaway infrastructure bound
to localhost, fires the attack at itself, and shows which detection rule lights up. Nothing
here targets anyone; there are no credentials in the repository.

## The two acts

**1. Pre-auth takeover — CVE-2023-7028.** GitLab's self-service password reset accepted an
array of recipient addresses. A request naming both the victim and an attacker address had
the victim's reset link delivered to *both*. CVSS 10.0, in CISA KEV, EPSS ~95%. It affects
GitLab CE/EE 16.1–16.7 below the patch releases; the lab runs 16.7.0.

**2. The CI token behind it.** Modern CI doesn't store cloud credentials. A GitLab job mints
a short-lived OIDC `id_token`, and the cloud trusts GitLab as an OpenID provider to exchange
it for a secret — no standing credential. Once the attacker owns an admin, that trust is
reachable. The lab federates GitLab to an OpenBao JWT backend and shows three things:

- a job whose claims match a **project-and-ref-bound role** gets exactly one secret;
- a role **bound only on the issuer** hands that secret to *any* project's token from the
  same GitLab — a real, common misconfiguration;
- the token is a bearer JWT, so one **captured and replayed** outside its pipeline still
  works until it expires.

## What detects it

A forwarder (`watch.py`, pure classifiers in `parse.py`) reads three sources it cannot
write to — the mail catcher's API, OpenBao's audit log, and GitLab's request log — and ships
events to Wazuh. The correlation is done in the forwarder, not in a SIEM rate rule, because
a rule cannot tell a bound role from a loose one, a replayed token from a live pipeline, or
follow a reset into a secret read.

Rules (`wazuh/gitlabato_rules.xml`, 100790–100810), hung off the series' shared key=value
decoder:

| id | what it catches |
|----|------|
| 100792 | reset delivered to a second recipient (CVE-2023-7028) |
| 100794 / 100807 | admin sign-in; sign-in **during** an active reset-multi window (takeover) |
| 100796 / 100797 | CI OIDC login accepted / refused |
| 100798 | issuer-only role used (the misbinding) |
| 100799 | CI token used from outside its pipeline (replay) |
| 100802 | the secret read through a CI role |
| 100810 | **the chain**: a secret read during an active takeover |
| 100804 / 100805 / 100806 | heartbeat / feed gap / audit-log tamper |

## Run it

```
./up.sh            # brings up GitLab, a mail catcher, a dedicated OpenBao, and a runner
./wazuh/deploy.sh  # loads the rules on the manager (idempotent; proves them with logtest)
./chk.sh health    # and the other checks named in GATES.md
```

`up.sh` is idempotent and survives a restart. The forwarder runs as the user unit
`iam-gitlabato-forward`. Configuration and throwaway secrets live in `.env` /
`.forwarder.env` (mode 600, never committed).

## What this lab does **not** claim

- **Detecting replay** rests on knowing the runner's address: a token used from any other
  source is flagged. A token stolen and replayed *from the runner itself* looks legitimate.
  The honest control is the token's own lifetime, which OpenBao enforces.
- OpenBao HMACs the validation-error text in its audit log, so a forged signature and a
  wrong-claims refusal cannot be told apart from the audit alone; both are one refusal.
- The reset-multi signal is read at the **mail catcher**, where the second recipient is
  plainly visible. A production detection would also want GitLab's own audit stream.
- The CI runner uses the **shell executor**: a pipeline's job runs as the runner's user in
  its container. That is fine for a single-tenant lab and nowhere near production-safe.
- UDP syslog is lossy and unordered; the forwarder polls mail (slower) and tails the audit
  log (faster), so under load the reset-multi can reach the manager after the sign-in it
  should precede. The lab sequences its own checks to avoid this.

## Files

`up.sh` bring-up · `watch.py` forwarder · `parse.py` classifiers · `exploit.py` the attack ·
`ci/.gitlab-ci.yml` the pipeline · `vault-config/` OpenBao config and the CI policy ·
`wazuh/` rules + deploy · `test_parse.py` + `mutate.py` offline tests · `chk.sh` the checks ·
`GATES.md` the acceptance ledger as it was run.
