package enterprise

import (
	"testing"
)

func TestNewUser(t *testing.T) {
	u := NewUser("u1", "jdoe", "jdoe@example.com", RoleAdmin)
	if u.ID != "u1" {
		t.Fatalf("expected ID 'u1', got %q", u.ID)
	}
	if u.Username != "jdoe" {
		t.Fatalf("expected username 'jdoe', got %q", u.Username)
	}
	if u.Email != "jdoe@example.com" {
		t.Fatalf("expected email 'jdoe@example.com', got %q", u.Email)
	}
	if u.Role != RoleAdmin {
		t.Fatalf("expected role 'admin', got %s", u.Role)
	}
	if !u.Enabled {
		t.Fatal("expected enabled true")
	}
	if u.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
}

func TestUserHasPermission(t *testing.T) {
	// Admin has all permissions
	admin := NewUser("u1", "admin", "admin@example.com", RoleAdmin)
	if !admin.HasPermission(PermissionRead) {
		t.Fatal("expected admin to have read permission")
	}
	if !admin.HasPermission(PermissionWrite) {
		t.Fatal("expected admin to have write permission")
	}
	if !admin.HasPermission(PermissionAdmin) {
		t.Fatal("expected admin to have admin permission")
	}
	if !admin.HasPermission(PermissionAudit) {
		t.Fatal("expected admin to have audit permission")
	}

	// Operator has read/write
	op := NewUser("u2", "operator", "operator@example.com", RoleOperator)
	if !op.HasPermission(PermissionRead) {
		t.Fatal("expected operator to have read permission")
	}
	if !op.HasPermission(PermissionWrite) {
		t.Fatal("expected operator to have write permission")
	}
	if op.HasPermission(PermissionAdmin) {
		t.Fatal("expected operator not to have admin permission")
	}
	if op.HasPermission(PermissionAudit) {
		t.Fatal("expected operator not to have audit permission")
	}

	// Auditor has read/audit
	aud := NewUser("u3", "auditor", "auditor@example.com", RoleAuditor)
	if !aud.HasPermission(PermissionRead) {
		t.Fatal("expected auditor to have read permission")
	}
	if !aud.HasPermission(PermissionAudit) {
		t.Fatal("expected auditor to have audit permission")
	}
	if aud.HasPermission(PermissionWrite) {
		t.Fatal("expected auditor not to have write permission")
	}

	// Viewer has read only
	viewer := NewUser("u4", "viewer", "viewer@example.com", RoleViewer)
	if !viewer.HasPermission(PermissionRead) {
		t.Fatal("expected viewer to have read permission")
	}
	if viewer.HasPermission(PermissionWrite) {
		t.Fatal("expected viewer not to have write permission")
	}
	if viewer.HasPermission(PermissionAdmin) {
		t.Fatal("expected viewer not to have admin permission")
	}
	if viewer.HasPermission(PermissionAudit) {
		t.Fatal("expected viewer not to have audit permission")
	}
}

func TestNewCentralizedPolicy(t *testing.T) {
	p := NewCentralizedPolicy("p1", "TLS Policy", "Require TLS 1.3", "{\"tls_version\": \"1.3\"}", "admin")
	if p.ID != "p1" {
		t.Fatalf("expected ID 'p1', got %q", p.ID)
	}
	if p.Name != "TLS Policy" {
		t.Fatalf("expected name 'TLS Policy', got %q", p.Name)
	}
	if p.Description != "Require TLS 1.3" {
		t.Fatalf("expected description 'Require TLS 1.3', got %q", p.Description)
	}
	if p.PolicyContent != "{\"tls_version\": \"1.3\"}" {
		t.Fatalf("expected policyContent, got %q", p.PolicyContent)
	}
	if !p.Enabled {
		t.Fatal("expected enabled true")
	}
	if p.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
	if p.UpdatedAt == "" {
		t.Fatal("expected UpdatedAt to be set")
	}
}

func TestNewCentralizedInventory(t *testing.T) {
	inv := NewCentralizedInventory("inv1", "asset-1", "denck.pro", "tls_endpoint")
	if inv.ID != "inv1" {
		t.Fatalf("expected ID 'inv1', got %q", inv.ID)
	}
	if inv.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", inv.AssetID)
	}
	if inv.Name != "denck.pro" {
		t.Fatalf("expected name 'denck.pro', got %q", inv.Name)
	}
	if inv.AssetType != "tls_endpoint" {
		t.Fatalf("expected assetType 'tls_endpoint', got %q", inv.AssetType)
	}
	if inv.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
}

func TestNewDistributedAgent(t *testing.T) {
	a := NewDistributedAgent("a1", "agent-1", "192.168.1.100", 8080)
	if a.ID != "a1" {
		t.Fatalf("expected ID 'a1', got %q", a.ID)
	}
	if a.Name != "agent-1" {
		t.Fatalf("expected name 'agent-1', got %q", a.Name)
	}
	if a.Host != "192.168.1.100" {
		t.Fatalf("expected host '192.168.1.100', got %q", a.Host)
	}
	if a.Port != 8080 {
		t.Fatalf("expected port 8080, got %d", a.Port)
	}
	if a.Status != AgentStatusOnline {
		t.Fatalf("expected status 'online', got %s", a.Status)
	}
	if !a.Enabled {
		t.Fatal("expected enabled true")
	}
	if a.LastSeen == "" {
		t.Fatal("expected LastSeen to be set")
	}
}

func TestNewSIEMAlert(t *testing.T) {
	alert := NewSIEMAlert("a1", "asset-1", "Cert Expired", "Certificate has expired", "critical")
	if alert.ID != "a1" {
		t.Fatalf("expected ID 'a1', got %q", alert.ID)
	}
	if alert.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", alert.AssetID)
	}
	if alert.Title != "Cert Expired" {
		t.Fatalf("expected title 'Cert Expired', got %q", alert.Title)
	}
	if alert.Description != "Certificate has expired" {
		t.Fatalf("expected description, got %q", alert.Description)
	}
	if alert.Severity != "critical" {
		t.Fatalf("expected severity 'critical', got %s", alert.Severity)
	}
	if alert.Status != "open" {
		t.Fatalf("expected status 'open', got %s", alert.Status)
	}
	if alert.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
	if alert.Evidence == nil {
		t.Fatal("expected Evidence to be initialized")
	}
}

func TestNewEnterpriseManager(t *testing.T) {
	m := NewEnterpriseManager()
	if m.users == nil {
		t.Fatal("expected users map to be initialized")
	}
	if m.policies == nil {
		t.Fatal("expected policies map to be initialized")
	}
	if m.inventory == nil {
		t.Fatal("expected inventory map to be initialized")
	}
	if m.agents == nil {
		t.Fatal("expected agents map to be initialized")
	}
	if m.alerts == nil {
		t.Fatal("expected alerts map to be initialized")
	}
}

func TestEngineCreateUser(t *testing.T) {
	m := NewEnterpriseManager()
	u := m.CreateUser("jdoe", "jdoe@example.com", RoleAdmin)
	if u.ID == "" {
		t.Fatal("expected user ID to be generated")
	}
	if u.Username != "jdoe" {
		t.Fatalf("expected username 'jdoe', got %q", u.Username)
	}
	if u.Email != "jdoe@example.com" {
		t.Fatalf("expected email 'jdoe@example.com', got %q", u.Email)
	}
	if u.Role != RoleAdmin {
		t.Fatalf("expected role 'admin', got %s", u.Role)
	}

	got, ok := m.GetUser(u.ID)
	if !ok {
		t.Fatal("expected user to be found")
	}
	if got.ID != u.ID {
		t.Fatalf("expected user ID %q, got %q", u.ID, got.ID)
	}

	_, ok = m.GetUser("nonexistent")
	if ok {
		t.Fatal("expected user not found")
	}
}

func TestEngineListUsers(t *testing.T) {
	m := NewEnterpriseManager()
	m.CreateUser("jdoe", "jdoe@example.com", RoleAdmin)
	m.CreateUser("jsmith", "jsmith@example.com", RoleOperator)
	users := m.ListUsers()
	if len(users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(users))
	}
}

func TestEngineCreatePolicy(t *testing.T) {
	m := NewEnterpriseManager()
	p := m.CreatePolicy("TLS Policy", "Require TLS 1.3", "{\"tls_version\": \"1.3\"}", "admin")
	if p.ID == "" {
		t.Fatal("expected policy ID to be generated")
	}
	if p.Name != "TLS Policy" {
		t.Fatalf("expected name 'TLS Policy', got %q", p.Name)
	}
	if p.Description != "Require TLS 1.3" {
		t.Fatalf("expected description 'Require TLS 1.3', got %q", p.Description)
	}
	if p.PolicyContent != "{\"tls_version\": \"1.3\"}" {
		t.Fatalf("expected policyContent, got %q", p.PolicyContent)
	}

	got, ok := m.GetPolicy(p.ID)
	if !ok {
		t.Fatal("expected policy to be found")
	}
	if got.ID != p.ID {
		t.Fatalf("expected policy ID %q, got %q", p.ID, got.ID)
	}
}

func TestEngineListPolicies(t *testing.T) {
	m := NewEnterpriseManager()
	m.CreatePolicy("TLS Policy", "Require TLS 1.3", "{\"tls_version\": \"1.3\"}", "admin")
	m.CreatePolicy("PQC Policy", "Require PQC", "{\"pqc\": true}", "admin")
	policies := m.ListPolicies()
	if len(policies) != 2 {
		t.Fatalf("expected 2 policies, got %d", len(policies))
	}
}

func TestEngineCreateInventory(t *testing.T) {
	m := NewEnterpriseManager()
	inv := m.CreateInventory("asset-1", "denck.pro", "tls_endpoint")
	if inv.ID == "" {
		t.Fatal("expected inventory ID to be generated")
	}
	if inv.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", inv.AssetID)
	}
	if inv.Name != "denck.pro" {
		t.Fatalf("expected name 'denck.pro', got %q", inv.Name)
	}
	if inv.AssetType != "tls_endpoint" {
		t.Fatalf("expected assetType 'tls_endpoint', got %q", inv.AssetType)
	}

	got, ok := m.GetInventory(inv.ID)
	if !ok {
		t.Fatal("expected inventory to be found")
	}
	if got.ID != inv.ID {
		t.Fatalf("expected inventory ID %q, got %q", inv.ID, got.ID)
	}
}

func TestEngineListInventory(t *testing.T) {
	m := NewEnterpriseManager()
	m.CreateInventory("asset-1", "denck.pro", "tls_endpoint")
	m.CreateInventory("asset-2", "example.com", "tls_endpoint")
	inventory := m.ListInventory()
	if len(inventory) != 2 {
		t.Fatalf("expected 2 inventory entries, got %d", len(inventory))
	}
}

func TestEngineCreateAgent(t *testing.T) {
	m := NewEnterpriseManager()
	agent := m.CreateAgent("agent-1", "192.168.1.100", 8080)
	if agent.ID == "" {
		t.Fatal("expected agent ID to be generated")
	}
	if agent.Name != "agent-1" {
		t.Fatalf("expected name 'agent-1', got %q", agent.Name)
	}
	if agent.Host != "192.168.1.100" {
		t.Fatalf("expected host '192.168.1.100', got %q", agent.Host)
	}
	if agent.Port != 8080 {
		t.Fatalf("expected port 8080, got %d", agent.Port)
	}
	if agent.Status != AgentStatusOnline {
		t.Fatalf("expected status 'online', got %s", agent.Status)
	}

	got, ok := m.GetAgent(agent.ID)
	if !ok {
		t.Fatal("expected agent to be found")
	}
	if got.ID != agent.ID {
		t.Fatalf("expected agent ID %q, got %q", agent.ID, got.ID)
	}
}

func TestEngineListAgents(t *testing.T) {
	m := NewEnterpriseManager()
	m.CreateAgent("agent-1", "192.168.1.100", 8080)
	m.CreateAgent("agent-2", "192.168.1.101", 8081)
	agents := m.ListAgents()
	if len(agents) != 2 {
		t.Fatalf("expected 2 agents, got %d", len(agents))
	}
}

func TestEngineCreateAlert(t *testing.T) {
	m := NewEnterpriseManager()
	alert := m.CreateAlert("asset-1", "Cert Expired", "Certificate has expired", "critical")
	if alert.ID == "" {
		t.Fatal("expected alert ID to be generated")
	}
	if alert.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", alert.AssetID)
	}
	if alert.Title != "Cert Expired" {
		t.Fatalf("expected title 'Cert Expired', got %q", alert.Title)
	}
	if alert.Description != "Certificate has expired" {
		t.Fatalf("expected description, got %q", alert.Description)
	}
	if alert.Severity != "critical" {
		t.Fatalf("expected severity 'critical', got %s", alert.Severity)
	}
	if alert.Status != "open" {
		t.Fatalf("expected status 'open', got %s", alert.Status)
	}

	got, ok := m.GetAlert(alert.ID)
	if !ok {
		t.Fatal("expected alert to be found")
	}
	if got.ID != alert.ID {
		t.Fatalf("expected alert ID %q, got %q", alert.ID, got.ID)
	}
}

func TestEngineListAlerts(t *testing.T) {
	m := NewEnterpriseManager()
	m.CreateAlert("asset-1", "Cert Expired", "Certificate has expired", "critical")
	m.CreateAlert("asset-2", "Policy Violation", "Policy not met", "high")
	alerts := m.ListAlerts()
	if len(alerts) != 2 {
		t.Fatalf("expected 2 alerts, got %d", len(alerts))
	}
}

func TestEngineResolveAlert(t *testing.T) {
	m := NewEnterpriseManager()
	alert := m.CreateAlert("asset-1", "Cert Expired", "Certificate has expired", "critical")
	if err := m.ResolveAlert(alert.ID); err != nil {
		t.Fatal(err)
	}
	alerts := m.ListAlerts()
	if len(alerts) != 1 || alerts[0].Status != "resolved" {
		t.Fatalf("expected alert to be resolved, got status %s", alerts[0].Status)
	}
	if alerts[0].ResolvedAt == "" {
		t.Fatal("expected ResolvedAt to be set")
	}
}

func TestEngineGetOpenAlertCount(t *testing.T) {
	m := NewEnterpriseManager()
	m.CreateAlert("asset-1", "Cert Expired", "Certificate has expired", "critical")
	m.CreateAlert("asset-2", "Policy Violation", "Policy not met", "high")

	if m.GetOpenAlertCount() != 2 {
		t.Fatalf("expected 2 open alerts, got %d", m.GetOpenAlertCount())
	}

	alerts := m.ListAlerts()
	if err := m.ResolveAlert(alerts[0].ID); err != nil {
		t.Fatal(err)
	}

	if m.GetOpenAlertCount() != 1 {
		t.Fatalf("expected 1 open alert after resolution, got %d", m.GetOpenAlertCount())
	}
}

func TestEngineGetCounts(t *testing.T) {
	m := NewEnterpriseManager()
	m.CreateUser("user1", "user1@example.com", RoleAdmin)
	m.CreateUser("user2", "user2@example.com", RoleOperator)
	if m.GetUserCount() != 2 {
		t.Fatalf("expected 2 users, got %d", m.GetUserCount())
	}

	m.CreatePolicy("Policy 1", "Desc 1", "{\"policy\": true}", "admin")
	if m.GetPolicyCount() != 1 {
		t.Fatalf("expected 1 policy, got %d", m.GetPolicyCount())
	}

	m.CreateInventory("asset-1", "denck.pro", "tls_endpoint")
	if m.GetInventoryCount() != 1 {
		t.Fatalf("expected 1 inventory entry, got %d", m.GetInventoryCount())
	}

	m.CreateAgent("agent-1", "192.168.1.100", 8080)
	if m.GetAgentCount() != 1 {
		t.Fatalf("expected 1 agent, got %d", m.GetAgentCount())
	}
}
