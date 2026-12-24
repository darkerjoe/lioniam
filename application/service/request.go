// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用接入申请提交、审核与目录落地用例（M3）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/google/uuid"
)

type CreateRequestInput struct {
	ApplicantUserID        string
	Name                   string
	Slug                   string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	AllowedGrantTypes      []string
	AllowedScopes          []string
	PermissionCatalog      []byte
}

type ApproveRequestInput struct {
	RequestID      string
	ReviewerUserID string
}

type ApproveRequestResult struct {
	Request domain.ApplicationRequest
	App     domain.Application
	Secret  string
}

type RejectRequestInput struct {
	RequestID      string
	ReviewerUserID string
	Reason         string
}

func (s *Service) CreateRequest(ctx context.Context, input CreateRequestInput) (domain.ApplicationRequest, error) {
	name := strings.TrimSpace(input.Name)
	slug, err := domain.ParseSlug(input.Slug, false)
	if err != nil {
		return domain.ApplicationRequest{}, err
	}
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return domain.ApplicationRequest{}, platformdomain.Validation("name", "application_request.name.invalid", "application request name must be 1-100 characters")
	}
	if strings.TrimSpace(input.ApplicantUserID) == "" {
		return domain.ApplicationRequest{}, platformdomain.Validation("applicant_user_id", "application_request.applicant.required", "applicant user id is required")
	}
	if _, err := s.opts.Apps.FindBySlug(ctx, slug); err == nil {
		return domain.ApplicationRequest{}, platformdomain.Conflict("application", "slug", "application.slug_conflict", fmt.Sprintf("application slug %q already exists", slug), domain.ErrAlreadyExists)
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domain.ApplicationRequest{}, err
	}
	if err := domain.ValidateRedirectURIs("redirect_uris", input.RedirectURIs); err != nil {
		return domain.ApplicationRequest{}, err
	}
	if err := domain.ValidateRedirectURIs("post_logout_redirect_uris", input.PostLogoutRedirectURIs); err != nil {
		return domain.ApplicationRequest{}, err
	}
	if err := domain.ValidateGrantTypes(input.AllowedGrantTypes); err != nil {
		return domain.ApplicationRequest{}, err
	}
	if err := domain.ValidateScopes(input.AllowedScopes); err != nil {
		return domain.ApplicationRequest{}, err
	}
	catalog, _, err := normalizePermissionCatalog(input.PermissionCatalog)
	if err != nil {
		return domain.ApplicationRequest{}, err
	}
	id, err := ids.New()
	if err != nil {
		return domain.ApplicationRequest{}, err
	}
	now := s.now()
	request := domain.ApplicationRequest{
		ID: id, ApplicantUserID: input.ApplicantUserID, Name: name, Slug: slug,
		RedirectURIs: nonNilStrings(input.RedirectURIs), PostLogoutRedirectURIs: nonNilStrings(input.PostLogoutRedirectURIs),
		AllowedGrantTypes: nonNilStrings(input.AllowedGrantTypes), AllowedScopes: nonNilStrings(input.AllowedScopes),
		PermissionCatalog: catalog, Status: domain.RequestPendingReview, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Requests.Create(txCtx, request); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"name": name, "slug": slug})
		if err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: actorType(input.ApplicantUserID), ActorID: input.ApplicantUserID,
			Action: "application_request.created", TargetType: "application_request", TargetID: request.ID,
			Result: "success", Metadata: metadata,
		})
	}); err != nil {
		return domain.ApplicationRequest{}, err
	}
	return request, nil
}

func (s *Service) ApproveRequest(ctx context.Context, input ApproveRequestInput) (ApproveRequestResult, error) {
	if strings.TrimSpace(input.RequestID) == "" || strings.TrimSpace(input.ReviewerUserID) == "" {
		return ApproveRequestResult{}, fmt.Errorf("request id and reviewer are required")
	}
	request, err := s.opts.Requests.FindByID(ctx, input.RequestID)
	if err != nil {
		return ApproveRequestResult{}, err
	}
	if request.Status != domain.RequestPendingReview {
		return ApproveRequestResult{}, fmt.Errorf("%w: application request is %s", domain.ErrInvalidState, request.Status)
	}
	if err := s.authorizeReview(ctx, request, input.ReviewerUserID, "approve"); err != nil {
		return ApproveRequestResult{}, err
	}
	_, draft, err := normalizePermissionCatalog(request.PermissionCatalog)
	if err != nil {
		return ApproveRequestResult{}, err
	}
	var result ApproveRequestResult
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		current, err := s.opts.Requests.FindByIDForUpdate(txCtx, request.ID)
		if err != nil {
			return err
		}
		if current.Status != domain.RequestPendingReview {
			return fmt.Errorf("%w: application request is %s", domain.ErrInvalidState, current.Status)
		}
		app, secret, err := s.Create(txCtx, CreateInput{
			Name: current.Name, Slug: current.Slug, ClientType: domain.ClientConfidential,
			TokenEndpointAuthMethod: domain.AuthMethodBasic,
			AllowedGrantTypes:       current.AllowedGrantTypes, RedirectURIs: current.RedirectURIs,
			PostLogoutRedirectURIs: current.PostLogoutRedirectURIs, AllowedScopes: current.AllowedScopes,
			Branding: domain.Branding{DisplayName: current.Name}, CreatedByUserID: input.ReviewerUserID,
		})
		if err != nil {
			return err
		}
		for _, item := range draft.ResourceTypes {
			if _, err := s.RegisterResourceType(txCtx, RegisterResourceTypeInput{
				AppID: app.AppID(), Key: item.Key, Description: item.Description, ActorUserID: input.ReviewerUserID,
			}); err != nil {
				return err
			}
		}
		for _, item := range draft.Permissions {
			if _, err := s.RegisterPermission(txCtx, RegisterPermissionInput{
				AppID: app.AppID(), ResourceKey: item.Resource, Action: item.Action,
				Description: item.Description, ActorUserID: input.ReviewerUserID,
			}); err != nil {
				return err
			}
		}
		now := s.now()
		current.Status = domain.RequestApproved
		current.ReviewerUserID = input.ReviewerUserID
		current.ReviewedAt = &now
		current.CreatedAppID = app.AppID()
		current.UpdatedAt = now
		if err := s.opts.Requests.Update(txCtx, current); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"app_id": app.AppID(), "slug": app.Slug()})
		if err != nil {
			return err
		}
		if err := s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: app.AppID(), ActorType: actorType(input.ReviewerUserID), ActorID: input.ReviewerUserID,
			Action: "application_request.approved", TargetType: "application_request", TargetID: current.ID,
			Result: "success", Metadata: metadata,
		}); err != nil {
			return err
		}
		result = ApproveRequestResult{Request: current, App: app, Secret: secret}
		return nil
	}); err != nil {
		return ApproveRequestResult{}, err
	}
	return result, nil
}

func (s *Service) RejectRequest(ctx context.Context, input RejectRequestInput) error {
	if strings.TrimSpace(input.RequestID) == "" || strings.TrimSpace(input.ReviewerUserID) == "" {
		return fmt.Errorf("request id and reviewer are required")
	}
	reason := strings.TrimSpace(input.Reason)
	if reason == "" {
		return fmt.Errorf("reject reason is required")
	}
	request, err := s.opts.Requests.FindByID(ctx, input.RequestID)
	if err != nil {
		return err
	}
	if request.Status != domain.RequestPendingReview {
		return fmt.Errorf("%w: application request is %s", domain.ErrInvalidState, request.Status)
	}
	if err := s.authorizeReview(ctx, request, input.ReviewerUserID, "reject"); err != nil {
		return err
	}
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		current, err := s.opts.Requests.FindByIDForUpdate(txCtx, request.ID)
		if err != nil {
			return err
		}
		if current.Status != domain.RequestPendingReview {
			return fmt.Errorf("%w: application request is %s", domain.ErrInvalidState, current.Status)
		}
		now := s.now()
		current.Status = domain.RequestRejected
		current.ReviewerUserID = input.ReviewerUserID
		current.ReviewedAt = &now
		current.RejectReason = reason
		current.UpdatedAt = now
		if err := s.opts.Requests.Update(txCtx, current); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"reason": reason})
		if err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			ActorType: actorType(input.ReviewerUserID), ActorID: input.ReviewerUserID,
			Action: "application_request.rejected", TargetType: "application_request", TargetID: current.ID,
			Result: "success", Metadata: metadata,
		})
	})
}

func (s *Service) GetRequest(ctx context.Context, requestID string) (domain.ApplicationRequest, error) {
	if _, err := uuid.Parse(requestID); err != nil {
		return domain.ApplicationRequest{}, domain.ErrRequestNotFound
	}
	return s.opts.Requests.FindByID(ctx, requestID)
}

func (s *Service) ListRequestsPage(ctx context.Context, status domain.RequestStatus, limit, offset int) ([]domain.ApplicationRequest, int64, error) {
	switch status {
	case "", domain.RequestPendingReview, domain.RequestApproved, domain.RequestRejected, domain.RequestCancelled:
	default:
		return nil, 0, fmt.Errorf("invalid application request status %q", status)
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	requests, err := s.opts.Requests.List(ctx, status, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	total, err := s.opts.Requests.Count(ctx, status)
	if err != nil {
		return nil, 0, err
	}
	return requests, total, nil
}

func (s *Service) ListRequests(ctx context.Context, status domain.RequestStatus, limit, offset int) ([]domain.ApplicationRequest, error) {
	switch status {
	case "", domain.RequestPendingReview, domain.RequestApproved, domain.RequestRejected, domain.RequestCancelled:
	default:
		return nil, fmt.Errorf("invalid application request status %q", status)
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	return s.opts.Requests.List(ctx, status, limit, offset)
}

func (s *Service) authorizeReview(ctx context.Context, request domain.ApplicationRequest, reviewerUserID, operation string) error {
	deny := func(reason string, domainErr error) error {
		metadata, _ := json.Marshal(map[string]any{"operation": operation, "reason": reason})
		if err := s.recordAudit(ctx, auditdomain.AuditEvent{
			ActorType: actorType(reviewerUserID), ActorID: reviewerUserID,
			Action: "application_request.review_denied", TargetType: "application_request", TargetID: request.ID,
			Result: "denied", Reason: reason, Metadata: metadata,
		}); err != nil {
			return err
		}
		return domainErr
	}
	if request.ApplicantUserID == reviewerUserID {
		return deny("self_review", domain.ErrSelfReview)
	}
	if s.opts.Reviewers == nil {
		return deny("reviewer_check_unavailable", domain.ErrForbidden)
	}
	ok, err := s.opts.Reviewers.IsPlatformAdmin(ctx, reviewerUserID)
	if err != nil {
		return err
	}
	if !ok {
		return deny("not_platform_admin", domain.ErrForbidden)
	}
	return nil
}
