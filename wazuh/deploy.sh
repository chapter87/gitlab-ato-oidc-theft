#!/bin/bash
# Put the GitLab-ATO / CI-OIDC rules on the Wazuh manager. Idempotent: no change, no restart.
#
#   SIEM_EXEC  how to run a command on the manager host (default: read from ../.env)
#
# Refuses to load if the shared key=value decoder and its base rule 100650 are not there,
# if the rule-id block clashes with another file, or if the manager's own configuration
# test fails; in that case the previous rules file is put back before anything is restarted.
# Proof of correct load order: crafted sample events must come out of the manager's own
# wazuh-logtest as the expected rule ids, including the two-line takeover->secret chain.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
[ -n "${SIEM_EXEC:-}" ] || SIEM_EXEC=$(sed -n 's/^SIEM_EXEC=//p' "$D/../.env" | sed 's/^"//; s/"$//')
[ -n "$SIEM_EXEC" ] || { echo "RULES_DEPLOY_FAIL SIEM_EXEC is not set"; exit 1; }
R=/var/ossec/etc/rules/zz_gitlabato_rules.xml
siem(){ $SIEM_EXEC "sh -c '$1'"; }

siem 'grep -q "decoder name=.nhilab-fields" /var/ossec/etc/decoders/*.xml && grep -q "rule id=.100650" /var/ossec/etc/rules/*.xml' \
  || { echo "RULES_DEPLOY_FAIL the shared key=value decoder or base rule 100650 is missing: load nhilab_decoder.xml first"; exit 1; }
# this build uses 100790-100799, 100802-100807 and 100810 (it deliberately skips 100800/
# 100801, which local_rules.xml owns). Clash-check exactly those ids, no wider.
clash=$(siem "grep -l \"rule id=.10079[0-9]\\|rule id=.10080[2-7]\\|rule id=.100810\" /var/ossec/etc/rules/*.xml /var/ossec/ruleset/rules/*.xml 2>/dev/null | grep -v zz_gitlabato_rules.xml | wc -l")
[ "$clash" = 0 ] || { echo "RULES_DEPLOY_FAIL some of rule ids 100790-100810 are already used by another file"; exit 1; }

L='Dec  1 00:00:00 lab nhilab: src=gitlabato'
# session A: reset-multi then secret-read -> the chain 100810 fires (which proves 100792 and
# 100802 both decode, since 100810 requires them). session B: a lone oidc-login -> 100796.
proofA(){ siem "printf \"%s\\n%s\\n\" \"$L event=reset-multi path=opsadmin remote=multiple from=recipients=2\" \"$L event=secret-read path=secret/data/ci/pushwatch remote=10.0.0.9 from=role=ci\" | /var/ossec/bin/wazuh-logtest 2>&1"; }
proofB(){ siem "printf \"%s\\n\" \"$L event=oidc-login path=root/pipeline-secrets remote=10.0.0.5 from=role=ci-bound;result=ok\" | /var/ossec/bin/wazuh-logtest 2>&1"; }

want=$(sha256sum < "$D/gitlabato_rules.xml" | cut -d' ' -f1)
have=$(siem "[ -f $R ] && sha256sum < $R | cut -d\" \" -f1 || echo none")
check_proof(){
  # capture first: wazuh-logtest exits nonzero, and pipefail would otherwise sink a match.
  local a b; a=$(proofA 2>/dev/null) || true; b=$(proofB 2>/dev/null) || true
  printf '%s' "$a" | grep -q "id: '100792'" || { echo "MISS reset"; return 1; }
  printf '%s' "$a" | grep -q "id: '100810'" || { echo "MISS chain"; return 1; }
  printf '%s' "$b" | grep -q "id: '100796'" || { echo "MISS oidc"; return 1; }
  return 0
}
if [ "$want" = "$have" ]; then
  check_proof >/dev/null 2>&1 || { echo "RULES_DEPLOY_FAIL in place but sample events do not reach the rules"; exit 1; }
  echo "RULES_DEPLOYED unchanged sha256=${want:0:12} sample=100792+100810+100796"; exit 0
fi

siem "[ -f $R ] && cp -p $R /root/zz_gitlabato_rules.xml.prev; cat > $R.new" < "$D/gitlabato_rules.xml"
siem "mv $R.new $R && chown wazuh:wazuh $R && chmod 660 $R"
if ! siem "/var/ossec/bin/wazuh-analysisd -t" >/dev/null 2>&1; then
  siem "if [ -f /root/zz_gitlabato_rules.xml.prev ]; then cp -p /root/zz_gitlabato_rules.xml.prev $R; else rm -f $R; fi"
  echo "RULES_DEPLOY_FAIL the manager's configuration test rejected the file; previous state restored"; exit 1
fi
siem "systemctl restart wazuh-manager"
up=
for i in $(seq 1 45); do siem "systemctl is-active -q wazuh-manager && /var/ossec/bin/wazuh-control status 2>/dev/null | grep \"wazuh-analysisd is running\" >/dev/null" && { up=1; break; }; sleep 2; done
[ -n "$up" ] || { echo "RULES_DEPLOY_FAIL the manager did not come back after the restart"; exit 1; }
check_proof >/dev/null 2>&1 || { echo "RULES_DEPLOY_FAIL loaded, but sample events do not reach the rules"; exit 1; }
echo "RULES_DEPLOYED restarted sha256=${want:0:12} sample=100792+100810+100796"
