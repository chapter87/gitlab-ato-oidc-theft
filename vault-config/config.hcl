// OpenBao for the GitLab-OIDC federation lab. Raft storage, single node, audit on.
// The audit device is the detection source; it is declared here (this OpenBao release
// refuses to enable audit devices through the API) so the engine never runs blind.
disable_mlock = true
ui            = false

storage "raft" {
  path    = "/openbao/file"
  node_id = "iamlab-gitlab-vault-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

cluster_addr = "http://127.0.0.1:8201"
api_addr     = "http://iamlab-gitlab-vault:8200"

// Every request and response is one JSON line; secrets stay HMAC'd by the server.
audit "file" "gitlabato" {
  options {
    file_path = "/openbao/logs/audit.log"
  }
}
