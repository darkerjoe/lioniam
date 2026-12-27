// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/request_test
// +----------------------------------------------------------------------
package domain

import (
	"testing"
	"time"

	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

func validRequestParams() NewApplicationRequestParams {
	return NewApplicationRequestParams{
		ID: testAppID, ApplicantUserID: testUserID, Name: "Requested App", Slug: "requested-app",
		RedirectURIs: []string{testRedirect}, AllowedGrantTypes: []string{"authorization_code"},
		AllowedScopes: []string{"openid"}, Status: RequestPendingReview,
		PermissionCatalog: CatalogDraft{
			ResourceTypes: []CatalogResourceType{{Key: "workflow", Description: "Workflows"}},
			Permissions:   []CatalogPermission{{Resource: "workflow", Action: "read"}},
		},
		CreatedAt: testNow, UpdatedAt: testNow,
	}
}

func TestNewApplicationRequestInvariants(t *testing.T) {
	request, err := NewApplicationRequest(validRequestParams())
	if err != nil {
		t.Fatalf("valid request: %v", err)
	}
	if request.ID() != testAppID || request.Status() != RequestPendingReview || request.Slug() != "requested-app" {
		t.Fatalf("unexpected request: %+v", request)
	}

	params := validRequestParams()
	params.Slug = "admin"
	if _, err := NewApplicationRequest(params); err == nil {
		t.Fatal("reserved request slug must be rejected")
	}
	params = validRequestParams()
	params.PermissionCatalog = CatalogDraft{Permissions: []CatalogPermission{{Resource: "missing", Action: "read"}}}
	if _, err := NewApplicationRequest(params); err == nil {
		t.Fatal("catalog permission without resource type must be rejected")
	}
	params = validRequestParams()
	params.ApplicantUserID = "not-a-uuid"
	if _, err := NewApplicationRequest(params); err == nil {
		t.Fatal("invalid applicant id must be rejected")
	}
}

func TestApplicationRequestDefensiveCopies(t *testing.T) {
	params := validRequestParams()
	params.RedirectURIs = []string{testRedirect}
	params.PermissionCatalog = CatalogDraft{
		ResourceTypes: []CatalogResourceType{{Key: "workflow"}},
		Permissions:   []CatalogPermission{{Resource: "workflow", Action: "read"}},
	}
	request, err := NewApplicationRequest(params)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	params.RedirectURIs[0] = "https://evil.example.com/callback"
	params.PermissionCatalog.ResourceTypes[0].Key = "changed"
	if request.RedirectURIs()[0] != testRedirect || request.PermissionCatalog().ResourceTypes[0].Key != "workflow" {
		t.Fatal("request shares caller slices")
	}
	redirects := request.RedirectURIs()
	redirects[0] = "https://evil.example.com/callback"
	catalog := request.PermissionCatalog()
	catalog.ResourceTypes[0].Key = "changed"
	if request.RedirectURIs()[0] != testRedirect || request.PermissionCatalog().ResourceTypes[0].Key != "workflow" {
		t.Fatal("request getters returned shared slices")
	}
}

func TestApplicationRequestStateTransitions(t *testing.T) {
	request, err := NewApplicationRequest(validRequestParams())
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	now := testNow.Add(time.Hour)
	approved, err := request.Approve(testUserID, testAppID, now)
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}
	if approved.Status() != RequestApproved || approved.ReviewerUserID() != testUserID ||
		approved.CreatedAppID() != testAppID || approved.ReviewedAt() == nil {
		t.Fatalf("unexpected approved request: %+v", approved)
	}
	if _, err := approved.Reject(testUserID, "late", now); err == nil {
		t.Fatal("approved request must not be rejected")
	} else if domainErr, ok := platformdomain.As(err); !ok || domainErr.Kind != platformdomain.KindInvalidState {
		t.Fatalf("invalid transition error = %v", err)
	}

	rejected, err := request.Reject(testUserID, "not eligible", now)
	if err != nil {
		t.Fatalf("reject request: %v", err)
	}
	if rejected.Status() != RequestRejected || rejected.RejectReason() != "not eligible" || rejected.ReviewedAt() == nil {
		t.Fatalf("unexpected rejected request: %+v", rejected)
	}
	if _, err := request.Reject(testUserID, "", now); err == nil {
		t.Fatal("empty reject reason must be rejected")
	}
}
