package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/securemesh/securemesh/internal/auth"
	"github.com/securemesh/securemesh/internal/models"
)

func TestTeam_ListMembers(t *testing.T) {
	server, store, tm := setupTestServer(t)
	orgID := "org-acme-1"

	// 1. Admin lists members
	adminToken, err := tm.GenerateToken("usr-admin-1", orgID, models.RoleOrgAdmin, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate admin token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/organizations/%s/members", orgID), nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from listing members, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var members []*models.OrganizationMemberDetails
	if err := json.Unmarshal(rec.Body.Bytes(), &members); err != nil {
		t.Fatalf("Failed to decode members list: %v", err)
	}

	if len(members) != 1 || members[0].Email != "admin@acme.com" {
		t.Fatalf("Expected seeded admin member in members list, got %+v", members)
	}

	// 2. Auditor can also read members (org:read)
	auditorToken, _ := tm.GenerateToken("usr-audit-1", orgID, models.RoleAuditor, false, time.Hour)
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/organizations/%s/members", orgID), nil)
	req.Header.Set("Authorization", "Bearer "+auditorToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Auditor should be able to view members, got %d", rec.Code)
	}

	// 3. Cross-tenant isolation: user from org-other cannot view org-acme-1 members
	_ = store.CreateOrganization(context.Background(), &models.Organization{
		ID:     "org-other-2",
		Name:   "Other Org",
		Slug:   "other-org",
		Status: "active",
	})
	foreignToken, _ := tm.GenerateToken("usr-foreign-1", "org-other-2", models.RoleOrgAdmin, false, time.Hour)
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/organizations/%s/members", orgID), nil)
	req.Header.Set("Authorization", "Bearer "+foreignToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("Cross-tenant member read must return 404 Not Found, got %d", rec.Code)
	}
}

func TestTeam_Invitations_Lifecycle(t *testing.T) {
	server, _, tm := setupTestServer(t)
	orgID := "org-acme-1"

	adminToken, err := tm.GenerateToken("usr-admin-1", orgID, models.RoleOrgAdmin, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate admin token: %v", err)
	}

	// 1. Create invitation for sarah@acme.com as security_admin
	invPayload := []byte(`{
		"email": "sarah@acme.com",
		"role_id": "security_admin"
	}`)
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/organizations/%s/invitations", orgID), bytes.NewReader(invPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Expected 201 Created for invitation, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var createdInv models.Invitation
	if err := json.Unmarshal(rec.Body.Bytes(), &createdInv); err != nil {
		t.Fatalf("Failed to parse created invitation: %v", err)
	}

	if createdInv.Email != "sarah@acme.com" || createdInv.RoleID != "security_admin" || createdInv.Token == "" {
		t.Fatalf("Unexpected invitation payload: %+v", createdInv)
	}

	// 2. List invitations
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/organizations/%s/invitations", orgID), nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from listing invitations, got %d", rec.Code)
	}

	var invList []*models.Invitation
	if err := json.Unmarshal(rec.Body.Bytes(), &invList); err != nil {
		t.Fatalf("Failed to decode invitations: %v", err)
	}
	if len(invList) != 1 || invList[0].ID != createdInv.ID {
		t.Fatalf("Expected 1 pending invitation in list, got %+v", invList)
	}

	// 3. Public landing verification: GET /v1/invitations/{token}
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/invitations/%s", createdInv.Token), nil)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from public invitation lookup, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var landingInfo map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &landingInfo)
	if landingInfo["email"] != "sarah@acme.com" || landingInfo["role_id"] != "security_admin" {
		t.Fatalf("Unexpected invitation metadata: %+v", landingInfo)
	}

	// 4. Revoke invitation
	req = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/organizations/%s/invitations/%s", orgID, createdInv.ID), nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("Expected 200 or 204 from revoke invitation, got %d", rec.Code)
	}

	// 5. Subsequent lookup on revoked invitation should return 400 Bad Request
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/invitations/%s", createdInv.Token), nil)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request for revoked invitation token, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestTeam_Invitation_Accept_NewUserRegistration(t *testing.T) {
	server, _, tm := setupTestServer(t)
	orgID := "org-acme-1"

	adminToken, err := tm.GenerateToken("usr-admin-1", orgID, models.RoleOrgAdmin, false, time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate admin token: %v", err)
	}

	// Create invite for new teammate
	invPayload := []byte(`{
		"email": "david@acme.com",
		"role_id": "policy_approver"
	}`)
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/organizations/%s/invitations", orgID), bytes.NewReader(invPayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("Failed to create invitation: %d", rec.Code)
	}

	var inv models.Invitation
	_ = json.Unmarshal(rec.Body.Bytes(), &inv)

	// Accept invitation as a new user (unauthenticated signup via token)
	acceptPayload := []byte(`{
		"full_name": "David Approver",
		"password": "ApproverPassword2026!"
	}`)
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/invitations/%s/accept", inv.Token), bytes.NewReader(acceptPayload))
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from invitation acceptance, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var acceptResp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &acceptResp); err != nil {
		t.Fatalf("Failed to parse accept response: %v", err)
	}

	newToken, ok := acceptResp["access_token"].(string)
	if !ok || newToken == "" {
		t.Fatal("Expected JWT access_token issued upon accepting invitation")
	}

	// Verify claims on new token
	claims, err := tm.VerifyToken(newToken)
	if err != nil {
		t.Fatalf("Failed to verify token issued on invitation acceptance: %v", err)
	}
	if claims.OrganizationID != orgID || claims.Role != "policy_approver" {
		t.Errorf("Unexpected claims on accepted token: %+v", claims)
	}

	// Verify user is now listed in organization members
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/organizations/%s/members", orgID), nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	var members []*models.OrganizationMemberDetails
	_ = json.Unmarshal(rec.Body.Bytes(), &members)

	if len(members) != 2 {
		t.Fatalf("Expected 2 members after David joined, got %d", len(members))
	}
	found := false
	for _, m := range members {
		if m.Email == "david@acme.com" && m.RoleID == "policy_approver" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("David was not found in the organization members list with policy_approver role")
	}
}

func TestTeam_MemberRoleUpdate_And_Removal(t *testing.T) {
	server, store, tm := setupTestServer(t)
	orgID := "org-acme-1"

	// Create second user & membership
	passHash, _ := auth.HashPassword("TestPass123!")
	memberUser := &models.User{
		ID:           "usr-charlie-1",
		Email:        "charlie@acme.com",
		PasswordHash: passHash,
		FullName:     "Charlie Tester",
		Status:       "active",
	}
	_ = store.CreateUser(context.Background(), memberUser)
	_ = store.CreateOrganizationMembership(context.Background(), &models.OrganizationMembership{
		ID:             "mem-charlie-1",
		OrganizationID: orgID,
		UserID:         memberUser.ID,
		RoleID:         models.RoleAuditor,
	})

	adminToken, _ := tm.GenerateToken("usr-admin-1", orgID, models.RoleOrgAdmin, false, time.Hour)

	// 1. Update Charlie's role to security_admin
	updatePayload := []byte(`{"role":"security_admin"}`)
	req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/v1/organizations/%s/members/%s/role", orgID, memberUser.ID), bytes.NewReader(updatePayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK from role update, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// Verify updated role in database
	mem, err := store.GetOrganizationMembership(context.Background(), orgID, memberUser.ID)
	if err != nil || mem.RoleID != models.RoleSecurityAdmin {
		t.Fatalf("Expected role updated to security_admin, got %+v", mem)
	}

	// 2. Remove Charlie from organization
	req = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/organizations/%s/members/%s", orgID, memberUser.ID), nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("Expected 204 No Content from member removal, got %d", rec.Code)
	}

	// Verify Charlie is no longer a member
	_, err = store.GetOrganizationMembership(context.Background(), orgID, memberUser.ID)
	if err == nil {
		t.Fatal("Expected Charlie's membership to be deleted from store")
	}
}

func TestTeam_Security_LastOwnerProtection(t *testing.T) {
	server, store, tm := setupTestServer(t)
	orgID := "org-acme-1"

	// Make admin user an org_owner
	_ = store.UpdateOrganizationMembershipRole(context.Background(), orgID, "usr-admin-1", models.RoleOrgOwner)

	adminToken, _ := tm.GenerateToken("usr-admin-1", orgID, models.RoleOrgOwner, false, time.Hour)

	// 1. Attempting to demote the sole owner should return 400 Bad Request
	demotePayload := []byte(`{"role":"auditor"}`)
	req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/v1/organizations/%s/members/%s/role", orgID, "usr-admin-1"), bytes.NewReader(demotePayload))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 Bad Request when attempting to demote last owner, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	// 2. Attempting to remove the sole owner should return 400 Bad Request
	req = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/organizations/%s/members/%s", orgID, "usr-admin-1"), nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 Bad Request when attempting to remove last owner, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}
