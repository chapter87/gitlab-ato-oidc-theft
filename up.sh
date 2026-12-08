#!/usr/bin/env bash
# Arsenal campaign build #4 — GitLab pre-auth account takeover (CVE-2023-7028) and the
# CI job's OIDC cloud token behind it. Idempotent: brings up GitLab (a version the CVE
# affects), a mail catcher (so a reset link can be observed where it is delivered), a
# dedicated OpenBao that trusts GitLab as an OIDC provider, and a CI runner. Safe to
# re-run; survives a restart. Everything is bound to localhost on this host.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
NET=iamlab-gitlabato
GL=iamlab-gitlab
MAIL=iamlab-gitlab-mail
VCTR=iamlab-gitlab-vault
RUN=iamlab-gitlab-runner
GL_IMG=docker.io/gitlab/gitlab-ce:16.7.0-ce.0
MAIL_IMG=docker.io/axllent/mailpit:latest
BAO_IMG=docker.io/openbao/openbao:2.7.2
RUN_IMG=docker.io/gitlab/gitlab-runner:v16.7.0
AUD=openbao-lab

say(){ printf '  %s\n' "$*"; }
die(){ printf '  FAILED: %s\n' "$*" >&2; exit 1; }
jget(){ python3 -c '
import sys, json
d=json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d = d[int(k)] if isinstance(d,list) else d[k]
print(d)' "$1" 2>/dev/null; }

umask 077
# --- .env: ports and throwaway credentials, mode 600 -----------------------------------
if [ ! -f "$D/.env" ]; then
  cat > "$D/.env" <<EOF
GL_PORT=18092
MAIL_PORT=18094
VAULT_PORT=18093
GL_ROOT_PW=$(openssl rand -hex 18)
OPSADMIN_PW=$(openssl rand -hex 18)
VICTIM_EMAIL=opsadmin@lab.local
ATTACKER_EMAIL=attacker@evil.lab
EXTURL=http://iamlab-gitlab
EOF
fi
set -a; . "$D/.env"; set +a
API="http://127.0.0.1:${VAULT_PORT}"
GLAPI="http://127.0.0.1:${GL_PORT}/api/v4"
setenv(){ local tmp; tmp=$(mktemp "$D/.env.XXXXXX"); grep -v "^$1=" "$D/.env" > "$tmp" || true
  printf '%s=%s\n' "$1" "$2" >> "$tmp"; mv "$tmp" "$D/.env"; }

podman network exists "$NET" 2>/dev/null || { podman network create "$NET" >/dev/null && say "network created"; }
mkdir -p "$D/state/captured" "$D/state/runner"
chmod 777 "$D/state/captured"   # the runner (its own uid) writes the captured token here

# --- mail catcher ----------------------------------------------------------------------
# GitLab sends the password-reset mail over SMTP; the catcher is where we observe to which
# address(es) it was delivered. No port but the web/API is published, on localhost.
if ! podman container exists "$MAIL"; then
  podman run -d --name "$MAIL" --network "$NET" -p "127.0.0.1:${MAIL_PORT}:8025" \
    "$MAIL_IMG" >/dev/null && say "mail catcher created"
else podman start "$MAIL" >/dev/null 2>&1 || true; fi

# --- GitLab CE (a version CVE-2023-7028 affects) ---------------------------------------
GLCONF="external_url 'http://iamlab-gitlab';
gitlab_rails['initial_root_password']='${GL_ROOT_PW}';
gitlab_rails['smtp_enable']=true;
gitlab_rails['smtp_address']='${MAIL}';
gitlab_rails['smtp_port']=1025;
gitlab_rails['smtp_enable_starttls_auto']=false;
gitlab_rails['smtp_tls']=false;
gitlab_rails['smtp_openssl_verify_mode']='none';
gitlab_rails['gitlab_email_from']='gitlab@lab.local';
gitlab_rails['gitlab_email_reply_to']='noreply@lab.local';
puma['worker_processes']=0;
sidekiq['max_concurrency']=5;
prometheus_monitoring['enable']=false;
gitlab_kas['enable']=false;
registry['enable']=false;
gitlab_rails['gitlab_shell_ssh_port']=2222;"
if ! podman container exists "$GL"; then
  podman run -d --name "$GL" --network "$NET" --hostname iamlab-gitlab \
    -p "127.0.0.1:${GL_PORT}:80" --shm-size=256m \
    -e GITLAB_OMNIBUS_CONFIG="$GLCONF" \
    -v iamlab-gitlab-config:/etc/gitlab -v iamlab-gitlab-logs:/var/log/gitlab \
    -v iamlab-gitlab-data:/var/opt/gitlab \
    "$GL_IMG" >/dev/null && say "GitLab created (first boot takes several minutes)"
else podman start "$GL" >/dev/null 2>&1 && say "GitLab started"; fi

say "waiting for GitLab to become healthy..."
for i in $(seq 1 120); do
  h=$(podman inspect -f '{{.State.Health.Status}}' "$GL" 2>/dev/null || echo none)
  [ "$h" = healthy ] && break
  sleep 5
done
[ "$(podman inspect -f '{{.State.Health.Status}}' "$GL" 2>/dev/null)" = healthy ] || die "GitLab not healthy"
for i in $(seq 1 30); do [ "$(curl -s -o /dev/null -w '%{http_code}' -m5 http://127.0.0.1:${GL_PORT}/users/sign_in)" = 200 ] && break; sleep 3; done
say "GitLab healthy"

# --- seed users, projects, a PAT and the runner registration token --------------------
# gitlab-rails runner is the reliable headless path. find_or_create everywhere so re-runs
# are no-ops. The victim is a second admin; the CVE takes over its account.
SEED=$(podman exec -i -e OPSPW="$OPSADMIN_PW" -e VEMAIL="$VICTIM_EMAIL" "$GL" gitlab-rails runner - <<'RUBY'
pw = ENV['OPSPW']; vemail = ENV['VEMAIL']
v = User.find_by_username('opsadmin')
unless v
  v = User.new(username:'opsadmin', email:vemail, name:'Ops Admin',
               password:pw, password_confirmation:pw, admin:true)
  v.skip_confirmation!; v.save!
end
root = User.find_by_username('root')
def ensure_project(owner, name)
  p = Project.find_by_full_path("#{owner.username}/#{name}")
  return p if p
  Projects::CreateService.new(owner, name:name, path:name, namespace_id:owner.namespace.id,
    visibility_level:0, initialize_with_readme:false).execute
end
ps = ensure_project(root, 'pipeline-secrets')
po = ensure_project(root, 'unrelated-app')
[ps,po].each{|p| p.update!(shared_runners_enabled:true) if p.respond_to?(:shared_runners_enabled) }
tok = root.personal_access_tokens.active.find_by(name:'lab-api')
unless tok
  tok = root.personal_access_tokens.create!(scopes:['api'], name:'lab-api', expires_at:30.days.from_now)
end
puts "PAT=#{tok.token}" if tok.token
puts "REGTOK=#{Gitlab::CurrentSettings.current_application_settings.runners_registration_token}"
puts "PROJ_SECRETS=#{ps.id}"
puts "PROJ_OTHER=#{po.id}"
puts "SEED_OK"
RUBY
)
echo "$SEED" | grep -q SEED_OK || { echo "$SEED" | tail -20; die "GitLab seed"; }
PAT=$(echo "$SEED" | sed -n 's/^PAT=//p' | head -1)
REGTOK=$(echo "$SEED" | sed -n 's/^REGTOK=//p' | head -1)
PROJ_SECRETS=$(echo "$SEED" | sed -n 's/^PROJ_SECRETS=//p' | head -1)
PROJ_OTHER=$(echo "$SEED" | sed -n 's/^PROJ_OTHER=//p' | head -1)
[ -n "$PAT" ] && setenv GL_PAT "$PAT" || PAT="$GL_PAT"
setenv PROJ_SECRETS "$PROJ_SECRETS"; setenv PROJ_OTHER "$PROJ_OTHER"
say "seeded: opsadmin (victim admin), projects ${PROJ_SECRETS}/${PROJ_OTHER}, api token"

# --- commit the pipeline file to both projects (idempotent) ---------------------------
put_ci(){ # project-id
  local pid=$1 cur
  cur=$(curl -s -m10 -H "PRIVATE-TOKEN: $PAT" "$GLAPI/projects/$pid/repository/files/.gitlab-ci.yml?ref=main" -o /dev/null -w '%{http_code}')
  local content; content=$(base64 -w0 < "$D/ci/.gitlab-ci.yml")
  if [ "$cur" = 200 ]; then
    curl -s -m15 -X PUT -H "PRIVATE-TOKEN: $PAT" -H 'Content-Type: application/json' \
      "$GLAPI/projects/$pid/repository/files/.gitlab-ci.yml" \
      -d "{\"branch\":\"main\",\"encoding\":\"base64\",\"content\":\"$content\",\"commit_message\":\"update ci\"}" >/dev/null
  else
    curl -s -m15 -X POST -H "PRIVATE-TOKEN: $PAT" -H 'Content-Type: application/json' \
      "$GLAPI/projects/$pid/repository/files/.gitlab-ci.yml" \
      -d "{\"branch\":\"main\",\"encoding\":\"base64\",\"content\":\"$content\",\"commit_message\":\"add ci\"}" >/dev/null
  fi
}
put_ci "$PROJ_SECRETS"; put_ci "$PROJ_OTHER"
say "pipeline committed to both projects"

# --- CI runner (shell executor) --------------------------------------------------------
if ! podman container exists "$RUN"; then
  podman run -d --name "$RUN" --network "$NET" \
    -v "$D/state/runner:/etc/gitlab-runner:z" -v "$D/state/captured:/captured:z" \
    "$RUN_IMG" >/dev/null && say "runner created"
else podman start "$RUN" >/dev/null 2>&1 || true; fi
# register once (config.toml persists on the host mount)
if ! grep -qs 'token =' "$D/state/runner/config.toml" 2>/dev/null; then
  podman exec "$RUN" gitlab-runner register --non-interactive \
    --url "http://iamlab-gitlab" --registration-token "$REGTOK" \
    --executor shell --description lab-shell --run-untagged=true --locked=false --tag-list lab >/dev/null \
    && say "runner registered (shell executor)"
  podman restart "$RUN" >/dev/null
fi

# --- OpenBao (dedicated), OIDC trust of GitLab ----------------------------------------
chmod 644 "$D/vault-config/config.hcl"
if ! podman container exists "$VCTR"; then
  for v in iamlab-gitlabvault-data iamlab-gitlabvault-logs; do
    podman volume exists "$v" 2>/dev/null || podman volume create "$v" >/dev/null
    podman run --rm --user 0:0 --entrypoint chown -v "$v:/data" "$BAO_IMG" -R 100:1000 /data >/dev/null || die "volume ownership ($v)"
  done
  podman run -d --name "$VCTR" --network "$NET" -p "127.0.0.1:${VAULT_PORT}:8200" --entrypoint bao \
    -v "$D/vault-config/config.hcl:/openbao/config/config.hcl:ro,z" \
    -v iamlab-gitlabvault-data:/openbao/file -v iamlab-gitlabvault-logs:/openbao/logs \
    "$BAO_IMG" server -config=/openbao/config/config.hcl >/dev/null && say "secrets engine created"
else podman start "$VCTR" >/dev/null 2>&1 && say "secrets engine started"; fi
seal(){ curl -s -m4 "$API/v1/sys/seal-status" 2>/dev/null; }
for i in $(seq 1 30); do st=$(seal); [ -n "$st" ] && break; sleep 1; done
[ -n "${st:-}" ] || die "secrets engine not answering on $API"
if [ "$(printf '%s' "$st" | jget initialized)" != True ]; then
  init=$(podman exec -e BAO_ADDR=http://127.0.0.1:8200 "$VCTR" bao operator init -key-shares=1 -key-threshold=1 -format=json) || die "init"
  setenv VAULT_UNSEAL "$(printf '%s' "$init" | jget unseal_keys_b64.0)"
  setenv VAULT_ROOT "$(printf '%s' "$init" | jget root_token)"
  unset init; set -a; . "$D/.env"; set +a
  say "initialized"
fi
[ -n "${VAULT_UNSEAL:-}" ] && [ -n "${VAULT_ROOT:-}" ] || die "no unseal key/root token in .env"
[ "$(seal | jget sealed)" = True ] && { printf '{"key":"%s"}' "$VAULT_UNSEAL" | curl -s -m10 -X PUT --data @- "$API/v1/sys/unseal" >/dev/null; say "unsealed"; }
for i in $(seq 1 30); do [ "$(curl -s -o /dev/null -w '%{http_code}' -m3 "$API/v1/sys/health")" = 200 ] && break; sleep 1; done

export BAO_TOKEN="$VAULT_ROOT"
bao(){ podman exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN "$VCTR" bao "$@"; }
baoi(){ podman exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN "$VCTR" bao "$@"; }

# the audit device is declared in config.hcl (this release refuses API enable); verify it.
bao audit list 2>/dev/null | grep -q '^gitlabato/' || die "audit device 'gitlabato/' not active (declare it in vault-config/config.hcl)"
bao secrets list 2>/dev/null | grep -q '^secret/' || bao secrets enable -path=secret kv-v2 >/dev/null || die "enable kv"
bao auth list 2>/dev/null | grep -q '^jwt/' || bao auth enable jwt >/dev/null || die "enable jwt"
# make the role and the token's project_path visible in the audit log (not the raw jwt).
bao auth tune -audit-non-hmac-request-keys=role jwt/ >/dev/null 2>&1 || true
bao auth tune -audit-non-hmac-response-keys=role,project_path,ref,user_claim jwt/ >/dev/null 2>&1 || true
# GitLab's discovery doc advertises an https jwks_uri but serves only http here, so point
# OpenBao straight at the http JWKS and pin the issuer. OpenBao fetches the signing keys
# over the container network and checks every token's issuer against bound_issuer.
curl -s -m10 -H "X-Vault-Token: $BAO_TOKEN" -X POST \
  --data '{"jwks_url":"http://iamlab-gitlab/oauth/discovery/keys","bound_issuer":"http://iamlab-gitlab","default_role":"ci-bound"}' \
  "$API/v1/auth/jwt/config" >/dev/null || die "jwt config"

# the protected secret: build 3's read-only audit-DB credential (the cross-build link).
# value is a lab marker, not a live key.
CHAINMARK="LAB-CHAIN-$(openssl rand -hex 8)"
printf '{"data":{"role":"pushwatch_ro","note":"read-only privacyIDEA audit DB credential (build 3)","marker":"%s"}}' "$CHAINMARK" \
  | curl -s -m10 -H "X-Vault-Token: $BAO_TOKEN" -X POST --data @- "$API/v1/secret/data/ci/pushwatch" >/dev/null || die "write secret"
setenv CHAINMARK "$CHAINMARK"
# a decoy secret the CI role must NOT be able to read (for the least-privilege check)
printf '{"data":{"marker":"DECOY-%s"}}' "$(openssl rand -hex 6)" \
  | curl -s -m10 -H "X-Vault-Token: $BAO_TOKEN" -X POST --data @- "$API/v1/secret/data/ops/master" >/dev/null || true

podman cp "$D/vault-config/policies/ci-read.hcl" "$VCTR:/tmp/ci-read.hcl"
bao policy write ci-read /tmp/ci-read.hcl >/dev/null || die "policy"
# two roles, the whole point of G7:
#  ci-bound  — bound to the one project AND its default ref: tight, correct.
#  ci-loose  — bound only to the issuer: any job from this GitLab passes (the misconfig).
baorole(){ # name  bound_claims_json
  curl -s -m10 -H "X-Vault-Token: $BAO_TOKEN" -X POST \
    --data "{\"role_type\":\"jwt\",\"user_claim\":\"project_path\",\"bound_audiences\":\"$AUD\",\"bound_claims_type\":\"glob\",\"bound_claims\":$2,\"token_policies\":\"ci-read\",\"token_ttl\":\"5m\",\"token_max_ttl\":\"5m\"}" \
    "$API/v1/auth/jwt/role/$1" ; }
baorole ci-bound '{"project_path":"root/pipeline-secrets","ref":"main"}' >/dev/null 2>&1 || die "role ci-bound"
baorole ci-loose '{"iss":"http://iamlab-gitlab"}' >/dev/null 2>&1 || die "role ci-loose"
say "OIDC trust configured: roles ci-bound (project+ref) and ci-loose (issuer only)"

printf '\nBUILD4_UP_OK gitlab=%s vault=%s mail=%s runner=registered\n' \
  "http://127.0.0.1:${GL_PORT}" "$API" "http://127.0.0.1:${MAIL_PORT}"
