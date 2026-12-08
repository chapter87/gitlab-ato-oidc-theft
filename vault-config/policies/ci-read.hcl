# The policy a CI job's token carries. It may read exactly one secret and nothing else.
# No list, no write, no access to any other path. This is the least privilege G9 checks.
path "secret/data/ci/pushwatch" {
  capabilities = ["read"]
}
path "secret/metadata/ci/pushwatch" {
  capabilities = ["read"]
}
