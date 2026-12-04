// Package enterprise implements Phase 12: Enterprise Management for rdktls.
// It provides multi-user/RBAC, centralized policy/inventory, SIEM/automation,
// and distributed agents support.
package enterprise

import (
	"fmt"
	"time"
)

// Role represents a user role in the system.
type Role string

const (
	// RoleAdmin represents an administrator with full access.
	RoleAdmin Role = "admin"
	// RoleOperator represents an operator with read/write access.
	RoleOperator Role = "operator"
	// RoleAuditor represents an auditor with read-only access.
	RoleAuditor Role = "auditor"
	// RoleViewer represents a viewer with read-only access to limited data.
	RoleViewer Role = "viewer"
)

// Permission represents a specific permission.
type Permission string

const (
	// PermissionRead represents read access.
	PermissionRead Permission = "read"
	// PermissionWrite represents write access.
	PermissionWrite Permission = "write"
	// PermissionAdmin represents administrative access.
	PermissionAdmin Permission = "admin"
	// PermissionAudit represents audit access.
	PermissionAudit Permission = "audit"
)

// User represents a system user.
type User struct {
	// ID is a unique identifier for the user.
	ID string `json:"id"`
	// Username is the user's login name.
	Username string `json:"username"`
	// Email is the user's email address.
	Email string `json:"email,omitempty"`
	// Role is the user's role.
	Role Role `json:"role"`
	// Permissions is the list of permissions granted to the user.
	Permissions []Permission `json:"permissions,omitempty"`
	// Enabled indicates whether the user account is enabled.
	Enabled bool `json:"enabled"`
	// CreatedAt is when the user was created (RFC3339).
	CreatedAt string `json:"createdAt,omitempty"`
	// LastLogin is when the user last logged in (RFC3339).
	LastLogin string `json:"lastLogin,omitempty"`
}

// NewUser creates a new User.
func NewUser(id, username, email string, role Role) *User {
	now := time.Now().UTC().Format(time.RFC3339)
	return &User{
		ID:        id,
		Username:  username,
		Email:     email,
		Role:      role,
		Enabled:   true,
		CreatedAt: now,
	}
}

// HasPermission checks if the user has a specific permission.
func (u *User) HasPermission(permission Permission) bool {
	for _, p := range u.Permissions {
		if p == permission {
			return true
		}
	}
	// Role-based default permissions
	switch u.Role {
	case RoleAdmin:
		return true
	case RoleOperator:
		return permission == PermissionRead || permission == PermissionWrite
	case RoleAuditor:
		return permission == PermissionRead || permission == PermissionAudit
	case RoleViewer:
		return permission == PermissionRead
	}
	return false
}

// CentralizedPolicy represents a centralized policy managed across the enterprise.
type CentralizedPolicy struct {
	// ID is a unique identifier for the policy.
	ID string `json:"id"`
	// Name is a human-readable policy name.
	Name string `json:"name"`
	// Description describes the policy purpose.
	Description string `json:"description,omitempty"`
	// PolicyContent is the policy content (JSON/YAML).
	PolicyContent string `json:"policyContent"`
	// Version is the policy version.
	Version string `json:"version,omitempty"`
	// Enabled indicates whether the policy is enabled.
	Enabled bool `json:"enabled"`
	// Status is the current policy status.
	Status string `json:"status,omitempty"`
	// CreatedAt is when the policy was created (RFC3339).
	CreatedAt string `json:"createdAt,omitempty"`
	// UpdatedAt is when the policy was last updated (RFC3339).
	UpdatedAt string `json:"updated_at,omitempty"`
	// Owner is who owns the policy.
	Owner string `json:"owner,omitempty"`
}

// NewCentralizedPolicy creates a new CentralizedPolicy.
func NewCentralizedPolicy(id, name, description, policyContent, owner string) *CentralizedPolicy {
	now := time.Now().UTC().Format(time.RFC3339)
	return &CentralizedPolicy{
		ID:            id,
		Name:          name,
		Description:   description,
		PolicyContent: policyContent,
		Enabled:       true,
		Status:        "active",
		CreatedAt:     now,
		UpdatedAt:     now,
		Owner:         owner,
	}
}

// CentralizedInventory represents a centralized asset inventory.
type CentralizedInventory struct {
	// ID is a unique identifier for the inventory entry.
	ID string `json:"id"`
	// AssetID identifies the asset.
	AssetID string `json:"assetId"`
	// Name is a human-readable asset name.
	Name string `json:"name,omitempty"`
	// AssetType is the type of asset.
	AssetType string `json:"assetType,omitempty"`
	// Status is the current asset status.
	Status string `json:"status,omitempty"`
	// Owner is who owns the asset.
	Owner string `json:"owner,omitempty"`
	// Location is the asset location.
	Location string `json:"location,omitempty"`
	// CreatedAt is when the inventory entry was created (RFC3339).
	CreatedAt string `json:"createdAt,omitempty"`
	// UpdatedAt is when the inventory entry was last updated (RFC3339).
	UpdatedAt string `json:"updated_at,omitempty"`
}

// NewCentralizedInventory creates a new CentralizedInventory.
func NewCentralizedInventory(id, assetID, name, assetType string) *CentralizedInventory {
	now := time.Now().UTC().Format(time.RFC3339)
	return &CentralizedInventory{
		ID:        id,
		AssetID:   assetID,
		Name:      name,
		AssetType: assetType,
		CreatedAt: now,
		UpdatedAt: now,
	}
}

// DistributedAgent represents a distributed monitoring agent.
type DistributedAgent struct {
	// ID is a unique identifier for the agent.
	ID string `json:"id"`
	// Name is a human-readable agent name.
	Name string `json:"name"`
	// Host is the agent hostname or IP.
	Host string `json:"host,omitempty"`
	// Port is the agent port.
	Port int `json:"port,omitempty"`
	// Status is the current agent status.
	Status AgentStatus `json:"status"`
	// LastSeen is when the agent last checked in (RFC3339).
	LastSeen string `json:"lastSeen,omitempty"`
	// Version is the agent version.
	Version string `json:"version,omitempty"`
	// Enabled indicates whether the agent is enabled.
	Enabled bool `json:"enabled"`
}

// AgentStatus represents the status of a distributed agent.
type AgentStatus string

const (
	// AgentStatusOnline means the agent is online and reachable.
	AgentStatusOnline AgentStatus = "online"
	// AgentStatusOffline means the agent is offline.
	AgentStatusOffline AgentStatus = "offline"
	// AgentStatusDegraded means the agent is degraded.
	AgentStatusDegraded AgentStatus = "degraded"
	// AgentStatusUnknown means the agent status is unknown.
	AgentStatusUnknown AgentStatus = "unknown"
)

// NewDistributedAgent creates a new DistributedAgent.
func NewDistributedAgent(id, name, host string, port int) *DistributedAgent {
	now := time.Now().UTC().Format(time.RFC3339)
	return &DistributedAgent{
		ID:       id,
		Name:     name,
		Host:     host,
		Port:     port,
		Status:   AgentStatusOnline,
		LastSeen: now,
		Enabled:  true,
	}
}

// SIEMAlert represents a SIEM (Security Information and Event Management) alert.
type SIEMAlert struct {
	// ID is a unique identifier for the alert.
	ID string `json:"id"`
	// AssetID identifies the affected asset.
	AssetID string `json:"assetId,omitempty"`
	// Title is a human-readable alert title.
	Title string `json:"title"`
	// Description describes the alert.
	Description string `json:"description"`
	// Severity is the alert severity.
	Severity string `json:"severity"`
	// Status is the current alert status.
	Status string `json:"status"`
	// CreatedAt is when the alert was created (RFC3339).
	CreatedAt string `json:"createdAt,omitempty"`
	// ResolvedAt is when the alert was resolved (RFC3339).
	ResolvedAt string `json:"resolvedAt,omitempty"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
}

// NewSIEMAlert creates a new SIEMAlert.
func NewSIEMAlert(id, assetID, title, description, severity string) *SIEMAlert {
	return &SIEMAlert{
		ID:          id,
		AssetID:     assetID,
		Title:       title,
		Description: description,
		Severity:    severity,
		Status:      "open",
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		Evidence:    map[string]interface{}{},
	}
}

// EnterpriseManager manages enterprise management operations.
type EnterpriseManager struct {
	users       map[string]*User
	policies    map[string]*CentralizedPolicy
	inventory   map[string]*CentralizedInventory
	agents      map[string]*DistributedAgent
	alerts      map[string]*SIEMAlert
	nextCounter int
}

// NewEnterpriseManager creates a new EnterpriseManager.
func NewEnterpriseManager() *EnterpriseManager {
	return &EnterpriseManager{
		users:       make(map[string]*User),
		policies:    make(map[string]*CentralizedPolicy),
		inventory:   make(map[string]*CentralizedInventory),
		agents:      make(map[string]*DistributedAgent),
		alerts:      make(map[string]*SIEMAlert),
		nextCounter: 0,
	}
}

// nextCounterID generates a unique ID.
func (m *EnterpriseManager) nextCounterID() string {
	m.nextCounter++
	return fmt.Sprintf("ent-%d", m.nextCounter)
}

// CreateUser creates a new user.
func (m *EnterpriseManager) CreateUser(username, email string, role Role) *User {
	id := m.nextCounterID()
	user := NewUser(id, username, email, role)
	m.users[id] = user
	return user
}

// GetUser returns a user by ID.
func (m *EnterpriseManager) GetUser(id string) (*User, bool) {
	u, ok := m.users[id]
	return u, ok
}

// ListUsers returns all users.
func (m *EnterpriseManager) ListUsers() []*User {
	users := make([]*User, 0, len(m.users))
	for _, u := range m.users {
		users = append(users, u)
	}
	return users
}

// CreatePolicy creates a new centralized policy.
func (m *EnterpriseManager) CreatePolicy(name, description, policyContent, owner string) *CentralizedPolicy {
	id := m.nextCounterID()
	policy := NewCentralizedPolicy(id, name, description, policyContent, owner)
	m.policies[id] = policy
	return policy
}

// GetPolicy returns a policy by ID.
func (m *EnterpriseManager) GetPolicy(id string) (*CentralizedPolicy, bool) {
	p, ok := m.policies[id]
	return p, ok
}

// ListPolicies returns all policies.
func (m *EnterpriseManager) ListPolicies() []*CentralizedPolicy {
	policies := make([]*CentralizedPolicy, 0, len(m.policies))
	for _, p := range m.policies {
		policies = append(policies, p)
	}
	return policies
}

// CreateInventory creates a new centralized inventory entry.
func (m *EnterpriseManager) CreateInventory(assetID, name, assetType string) *CentralizedInventory {
	id := m.nextCounterID()
	inv := NewCentralizedInventory(id, assetID, name, assetType)
	m.inventory[id] = inv
	return inv
}

// GetInventory returns an inventory entry by ID.
func (m *EnterpriseManager) GetInventory(id string) (*CentralizedInventory, bool) {
	inv, ok := m.inventory[id]
	return inv, ok
}

// ListInventory returns all inventory entries.
func (m *EnterpriseManager) ListInventory() []*CentralizedInventory {
	inventory := make([]*CentralizedInventory, 0, len(m.inventory))
	for _, inv := range m.inventory {
		inventory = append(inventory, inv)
	}
	return inventory
}

// CreateAgent creates a new distributed agent.
func (m *EnterpriseManager) CreateAgent(name, host string, port int) *DistributedAgent {
	id := m.nextCounterID()
	agent := NewDistributedAgent(id, name, host, port)
	m.agents[id] = agent
	return agent
}

// GetAgent returns an agent by ID.
func (m *EnterpriseManager) GetAgent(id string) (*DistributedAgent, bool) {
	a, ok := m.agents[id]
	return a, ok
}

// ListAgents returns all agents.
func (m *EnterpriseManager) ListAgents() []*DistributedAgent {
	agents := make([]*DistributedAgent, 0, len(m.agents))
	for _, a := range m.agents {
		agents = append(agents, a)
	}
	return agents
}

// CreateAlert creates a new SIEM alert.
func (m *EnterpriseManager) CreateAlert(assetID, title, description, severity string) *SIEMAlert {
	id := m.nextCounterID()
	alert := NewSIEMAlert(id, assetID, title, description, severity)
	m.alerts[id] = alert
	return alert
}

// GetAlert returns an alert by ID.
func (m *EnterpriseManager) GetAlert(id string) (*SIEMAlert, bool) {
	alert, ok := m.alerts[id]
	return alert, ok
}

// ListAlerts returns all alerts.
func (m *EnterpriseManager) ListAlerts() []*SIEMAlert {
	alerts := make([]*SIEMAlert, 0, len(m.alerts))
	for _, alert := range m.alerts {
		alerts = append(alerts, alert)
	}
	return alerts
}

// ResolveAlert resolves a SIEM alert.
func (m *EnterpriseManager) ResolveAlert(id string) error {
	alert, ok := m.alerts[id]
	if !ok {
		return fmt.Errorf("alert %s not found", id)
	}
	alert.Status = "resolved"
	alert.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}

// GetOpenAlertCount returns the number of open alerts.
func (m *EnterpriseManager) GetOpenAlertCount() int {
	count := 0
	for _, alert := range m.alerts {
		if alert.Status != "resolved" && alert.Status != "closed" {
			count++
		}
	}
	return count
}

// GetUserCount returns the number of users.
func (m *EnterpriseManager) GetUserCount() int {
	return len(m.users)
}

// GetPolicyCount returns the number of policies.
func (m *EnterpriseManager) GetPolicyCount() int {
	return len(m.policies)
}

// GetInventoryCount returns the number of inventory entries.
func (m *EnterpriseManager) GetInventoryCount() int {
	return len(m.inventory)
}

// GetAgentCount returns the number of agents.
func (m *EnterpriseManager) GetAgentCount() int {
	return len(m.agents)
}
