package nginx

// Package nginx provides NGINX-specific detection and configuration helpers.
// Read-only inspection is implemented in internal/servers; mutation paths must
// require explicit authorization, backup, validation, and rollback.
const Type = "nginx"
