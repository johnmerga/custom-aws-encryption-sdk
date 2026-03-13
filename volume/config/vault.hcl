# ─── Storage ──────────────────────────────────────────────────────────────────
# Raft (integrated storage) — no external Consul dependency, production-ready.
storage "raft" {
  path    = "/vault/data"
  node_id = "vault-node-1"
}

# ─── Listener ─────────────────────────────────────────────────────────────────
listener "tcp" {
  address       = "0.0.0.0:8200"
  cluster_addr  = "0.0.0.0:8201"
  tls_disable   = "true"   # Enable TLS in production by providing cert/key paths
  # tls_cert_file = "/vault/config/certs/vault.crt"
  # tls_key_file  = "/vault/config/certs/vault.key"
}

# ─── API & Cluster ────────────────────────────────────────────────────────────
api_addr     = "http://0.0.0.0:8200"
cluster_addr = "http://0.0.0.0:8201"

# ─── UI ───────────────────────────────────────────────────────────────────────
ui = true

# ─── Logging ──────────────────────────────────────────────────────────────────
log_level  = "info"
log_format = "standard"

# ─── Telemetry (optional) ─────────────────────────────────────────────────────
# Uncomment to expose Prometheus metrics at /v1/sys/metrics?format=prometheus
# telemetry {
#   prometheus_retention_time = "30s"
#   disable_hostname          = true
# }
