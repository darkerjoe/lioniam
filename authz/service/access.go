// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Principal 解析、授权决策与资源 ACL 用例（M4）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/authz/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/clock"
	"github.com/darkerjoe/lioniam/platform/ids"
	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"
)

type AuthorizeRequest struct {
	TenantID     string
	ResourceType string
	ResourceID   string
	Action       string
	Context      map[string]any
}

type GrantInput struct {
	TenantID      string
	ResourceType  string
	ResourceID    string
	SubjectType   string
	SubjectID     string
	PermissionKey string
	ExpiresAt     *time.Time
	ActingUserID  string
}

func (s *Service) ResolvePrincipal(ctx context.Context, userID, requestedTenantID string) (domain.Principal, error) {
	if s.opts.Users == nil || s.opts.Access == nil || s.opts.PlatformAdmins == nil {
		return domain.Principal{}, fmt.Errorf("authz service: access dependencies are not configured")
	}
	user, err := s.opts.Users.FindByID(ctx, userID)
	if err != nil || user.Status() != identitydomain.UserActive {
		return domain.Principal{}, domain.ErrUserInactive
	}
	tenantIDs, homeTenantID, err := s.opts.Access.ListActiveTenants(ctx, userID)
	if err != nil {
		return domain.Principal{}, err
	}
	platformAdmin, err := s.opts.PlatformAdmins.IsPlatformAdmin(ctx, userID)
	if err != nil {
		return domain.Principal{}, err
	}
	if requestedTenantID != "" {
		if _, err := uuid.Parse(requestedTenantID); err != nil {
			return domain.Principal{}, domain.ErrTenantForbidden
		}
		active, err := s.opts.Access.TenantActive(ctx, requestedTenantID)
		if err != nil {
			return domain.Principal{}, err
		}
		if !active {
			return domain.Principal{}, domain.ErrTenantUnavailable
		}
		if !platformAdmin && !containsString(tenantIDs, requestedTenantID) {
			return domain.Principal{}, domain.ErrTenantForbidden
		}
	}
	return domain.Principal{
		UserID: user.ID(), SubjectID: user.ID(), SubjectType: "user", DisplayName: user.DisplayName(),
		Email: user.Email(), EmailVerified: user.EmailVerifiedAt() != nil, TenantIDs: tenantIDs,
		HomeTenantID: homeTenantID, PlatformAdmin: platformAdmin, Attributes: map[string]any{},
	}, nil
}

func (s *Service) Authorize(ctx context.Context, userID string, request AuthorizeRequest) (decision domain.Decision, err error) {
	if s.opts.Access == nil || s.opts.Users == nil || s.opts.Catalog == nil || s.opts.PlatformAdmins == nil {
		return domain.Decision{}, fmt.Errorf("authz service: access dependencies are not configured")
	}
	defer func() {
		if err != nil {
			return
		}
		if auditErr := s.recordAuthorizeAudit(ctx, userID, request, decision); auditErr != nil {
			err = auditErr
			decision = domain.Decision{}
		}
	}()
	decision = domain.Decision{
		Reason: "no_matching_policy",
		Scope:  domain.DecisionScope{TenantID: request.TenantID, OwnerIDs: []string{}, ResourceIDs: []string{}},
	}
	if request.TenantID == "" || request.ResourceType == "" || request.Action == "" {
		decision.Reason = "invalid_request"
		return decision, nil
	}
	if _, err := uuid.Parse(request.TenantID); err != nil {
		decision.Reason = "tenant_mismatch"
		return decision, nil
	}
	user, err := s.opts.Users.FindByID(ctx, userID)
	if err != nil || user.Status() != identitydomain.UserActive {
		return domain.Decision{}, domain.ErrUserInactive
	}
	tenantIDs, _, err := s.opts.Access.ListActiveTenants(ctx, userID)
	if err != nil {
		return domain.Decision{}, err
	}
	platformAdmin, err := s.opts.PlatformAdmins.IsPlatformAdmin(ctx, userID)
	if err != nil {
		return domain.Decision{}, err
	}
	active, err := s.opts.Access.TenantActive(ctx, request.TenantID)
	if err != nil {
		return domain.Decision{}, err
	}
	policyVersion, err := s.opts.Access.GetRevision(ctx, request.TenantID)
	if err != nil {
		return domain.Decision{}, err
	}
	decision.PolicyVersion = policyVersion
	if !active || (!platformAdmin && !containsString(tenantIDs, request.TenantID)) {
		decision.Reason = "tenant_mismatch"
		return decision, nil
	}
	permission, err := s.opts.Catalog.FindPermission(ctx, request.Action)
	if err != nil {
		if errors.Is(err, applicationdomain.ErrNotFound) {
			decision.Reason = "unknown_permission"
			return decision, nil
		}
		return domain.Decision{}, err
	}
	if permission.ResourceType != request.ResourceType {
		decision.Reason = "resource_type_mismatch"
		return decision, nil
	}
	if platformAdmin {
		return allowDecision(decision, "platform_admin"), nil
	}
	roleAllowed, err := s.opts.Access.HasRolePermission(ctx, request.TenantID, userID, request.Action)
	if err != nil {
		return domain.Decision{}, err
	}
	if roleAllowed {
		return allowDecision(decision, "role_permission"), nil
	}
	grantAllowed, err := s.opts.Access.HasResourceGrant(ctx, request.TenantID, request.ResourceType,
		request.ResourceID, userID, request.Action, s.now())
	if err != nil {
		return domain.Decision{}, err
	}
	if grantAllowed {
		return allowDecision(decision, "resource_grant"), nil
	}
	return decision, nil
}

func (s *Service) AuthorizeBatch(ctx context.Context, userID string, requests []AuthorizeRequest) ([]domain.Decision, error) {
	if len(requests) > 100 {
		return nil, fmt.Errorf("authorize batch supports at most 100 requests")
	}
	decisions := make([]domain.Decision, len(requests))
	if len(requests) == 0 {
		return decisions, nil
	}
	if s.opts.Access == nil || s.opts.Users == nil || s.opts.Catalog == nil || s.opts.PlatformAdmins == nil {
		return nil, fmt.Errorf("authz service: access dependencies are not configured")
	}
	// 单个 batch 内缓存重复的用户/租户/权限查询结果；缓存只在本次 batch 生命周期内
	// 有效，不跨请求复用，避免牺牲权限变更的可见性。
	batch := *s
	batch.opts.Users = &batchUserReader{base: s.opts.Users, cache: newBatchCache[identitydomain.User]()}
	batch.opts.PlatformAdmins = &batchPlatformAdminChecker{
		PlatformAdminChecker: s.opts.PlatformAdmins, cache: newBatchCache[bool](),
	}
	batch.opts.Catalog = &batchCatalogReader{CatalogReader: s.opts.Catalog, cache: newBatchCache[applicationdomain.Permission]()}
	batch.opts.Access = &batchAccessRepository{
		AccessRepository: s.opts.Access,
		tenants:          newBatchCache[batchTenantList](),
		tenantActive:     newBatchCache[bool](),
		revisions:        newBatchCache[string](),
		rolePermission:   newBatchCache[bool](),
		resourceGrant:    newBatchCache[bool](),
	}
	batch.opts.Clock = clock.Fixed{At: s.now()}
	// 批量判定保持返回顺序不变，但限制并发度，避免 100 条请求串行执行审计写入
	// 放慢 batch p95，同时避免单次 batch 占满数据库连接池。
	const batchConcurrency = 2
	group, groupCtx := errgroup.WithContext(ctx)
	limit := make(chan struct{}, batchConcurrency)
	for index, request := range requests {
		index, request := index, request
		group.Go(func() error {
			select {
			case limit <- struct{}{}:
				defer func() { <-limit }()
			case <-groupCtx.Done():
				return groupCtx.Err()
			}
			decision, err := batch.Authorize(groupCtx, userID, request)
			if err != nil {
				return err
			}
			decisions[index] = decision
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	return decisions, nil
}

func (s *Service) Revision(ctx context.Context, tenantID string) (string, error) {
	if s.opts.Access == nil {
		return "", fmt.Errorf("authz service: access repository is not configured")
	}
	if _, err := uuid.Parse(tenantID); err != nil {
		return "", domain.ErrTenantUnavailable
	}
	active, err := s.opts.Access.TenantActive(ctx, tenantID)
	if err != nil {
		return "", err
	}
	if !active {
		return "", domain.ErrTenantUnavailable
	}
	return s.opts.Access.GetRevision(ctx, tenantID)
}

func (s *Service) CreateGrant(ctx context.Context, serviceAppID string, input GrantInput) (domain.ResourceGrant, error) {
	if s.opts.Access == nil || s.opts.Users == nil || s.opts.Catalog == nil || s.opts.Tx == nil {
		return domain.ResourceGrant{}, fmt.Errorf("authz service: grant dependencies are not configured")
	}
	if _, err := uuid.Parse(serviceAppID); err != nil {
		return domain.ResourceGrant{}, domain.ErrPermissionNotFound
	}
	if input.SubjectType == "" {
		input.SubjectType = "user"
	}
	if input.SubjectType != "user" {
		return domain.ResourceGrant{}, fmt.Errorf("resource grant subject_type must be user")
	}
	if _, err := uuid.Parse(input.SubjectID); err != nil {
		return domain.ResourceGrant{}, fmt.Errorf("invalid subject_id")
	}
	if _, err := uuid.Parse(input.TenantID); err != nil {
		return domain.ResourceGrant{}, domain.ErrTenantUnavailable
	}
	permission, err := s.opts.Catalog.FindPermission(ctx, input.PermissionKey)
	if err != nil {
		if errors.Is(err, applicationdomain.ErrNotFound) {
			return domain.ResourceGrant{}, domain.ErrPermissionNotFound
		}
		return domain.ResourceGrant{}, err
	}
	if permission.AppID != serviceAppID || permission.ResourceType != input.ResourceType {
		return domain.ResourceGrant{}, domain.ErrPermissionNotFound
	}
	active, err := s.opts.Access.TenantActive(ctx, input.TenantID)
	if err != nil {
		return domain.ResourceGrant{}, err
	}
	if !active {
		return domain.ResourceGrant{}, domain.ErrTenantUnavailable
	}
	subject, err := s.opts.Users.FindByID(ctx, input.SubjectID)
	if err != nil || subject.Status() != identitydomain.UserActive {
		return domain.ResourceGrant{}, fmt.Errorf("grant subject is not active")
	}
	now := s.now()
	if input.ExpiresAt != nil && !input.ExpiresAt.After(now) {
		return domain.ResourceGrant{}, fmt.Errorf("expires_at must be in the future")
	}
	grantID, err := ids.New()
	if err != nil {
		return domain.ResourceGrant{}, err
	}
	grant := domain.ResourceGrant{
		ID: grantID, TenantID: input.TenantID, ResourceType: input.ResourceType, ResourceID: input.ResourceID,
		SubjectType: input.SubjectType, SubjectID: input.SubjectID, PermissionKey: input.PermissionKey,
		GrantedByUserID: input.ActingUserID, ExpiresAt: input.ExpiresAt, CreatedAt: now,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Access.CreateGrant(txCtx, grant); err != nil {
			return err
		}
		if err := s.opts.Access.IncrementRevision(txCtx, grant.TenantID, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: serviceAppID, ActorType: "app", ActorID: serviceAppID,
			Action: "grant.created", TargetType: "resource_grant", TargetID: grant.ID, Result: "success",
			Metadata: grantAuditMetadata(grant, input.ActingUserID),
		})
	}); err != nil {
		return domain.ResourceGrant{}, err
	}
	return grant, nil
}

func (s *Service) DeleteGrant(ctx context.Context, serviceAppID, grantID string) error {
	if s.opts.Access == nil || s.opts.Catalog == nil || s.opts.Tx == nil {
		return fmt.Errorf("authz service: grant dependencies are not configured")
	}
	if _, err := uuid.Parse(serviceAppID); err != nil {
		return domain.ErrGrantNotFound
	}
	if _, err := uuid.Parse(grantID); err != nil {
		return domain.ErrGrantNotFound
	}
	grant, err := s.opts.Access.FindGrantByID(ctx, grantID)
	if err != nil {
		return err
	}
	permission, err := s.opts.Catalog.FindPermission(ctx, grant.PermissionKey)
	if err != nil || permission.AppID != serviceAppID {
		return domain.ErrGrantNotFound
	}
	now := s.now()
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.opts.Access.DeleteGrant(txCtx, grantID); err != nil {
			return err
		}
		if err := s.opts.Access.IncrementRevision(txCtx, grant.TenantID, now); err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: serviceAppID, ActorType: "app", ActorID: serviceAppID,
			Action: "grant.deleted", TargetType: "resource_grant", TargetID: grantID, Result: "success",
			Metadata: grantAuditMetadata(grant, ""),
		})
	}); err != nil {
		return err
	}
	return nil
}

func (s *Service) ListGrants(ctx context.Context, serviceAppID string, filter domain.GrantFilter) ([]domain.ResourceGrant, error) {
	if s.opts.Access == nil {
		return nil, fmt.Errorf("authz service: access repository is not configured")
	}
	if _, err := uuid.Parse(serviceAppID); err != nil {
		return nil, domain.ErrPermissionNotFound
	}
	if filter.TenantID == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}
	if _, err := uuid.Parse(filter.TenantID); err != nil {
		return nil, domain.ErrTenantUnavailable
	}
	active, err := s.opts.Access.TenantActive(ctx, filter.TenantID)
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, domain.ErrTenantUnavailable
	}
	filter.AppID = serviceAppID
	return s.opts.Access.ListGrants(ctx, filter)
}

func allowDecision(decision domain.Decision, reason string) domain.Decision {
	decision.Allow = true
	decision.Reason = reason
	decision.Fields = map[string][]string{"read": []string{"*"}, "write": []string{"*"}}
	return decision
}

func (s *Service) recordAuthorizeAudit(ctx context.Context, userID string, request AuthorizeRequest, decision domain.Decision) error {
	if s.opts.Audit == nil {
		return nil
	}
	result := "denied"
	if decision.Allow {
		result = "success"
	}
	metadata, _ := json.Marshal(map[string]any{
		"allow": decision.Allow, "reason": decision.Reason, "action": request.Action,
		"resource_type": request.ResourceType, "resource_id": request.ResourceID,
		"policy_version": decision.PolicyVersion,
	})
	tenantID := request.TenantID
	if _, err := uuid.Parse(tenantID); err != nil {
		tenantID = ""
	}
	return s.recordAudit(ctx, auditdomain.AuditEvent{
		TenantID: tenantID, ActorType: "user", ActorID: userID, Action: "authz.authorize",
		TargetType: request.ResourceType, TargetID: request.ResourceID, Result: result,
		Reason: decision.Reason, Metadata: metadata,
	})
}

func (s *Service) now() time.Time {
	if s.opts.Clock != nil {
		return s.opts.Clock.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) recordAudit(ctx context.Context, event auditdomain.AuditEvent) error {
	if s.opts.Audit == nil {
		return nil
	}
	if event.ID == "" {
		id, err := ids.New()
		if err != nil {
			return err
		}
		event.ID = id
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = s.now()
	}
	if event.Result == "" {
		event.Result = "success"
	}
	if len(event.Metadata) == 0 {
		event.Metadata = []byte(`{}`)
	}
	return s.opts.Audit.Record(ctx, event)
}

func grantAuditMetadata(grant domain.ResourceGrant, actingUserID string) []byte {
	metadata, _ := json.Marshal(map[string]any{
		"tenant_id": grant.TenantID, "resource_type": grant.ResourceType, "resource_id": grant.ResourceID,
		"subject_type": grant.SubjectType, "subject_id": grant.SubjectID, "permission_key": grant.PermissionKey,
		"acting_user_id": actingUserID,
	})
	return metadata
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
