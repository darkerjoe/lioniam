// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: core.Authorizer 的 LionIAM 远程适配器（M4）
// +----------------------------------------------------------------------
package lioniam

import (
	"context"
	"fmt"

	"github.com/darkerjoe/liongo/core"
)

// Authorizer 将 core.Authorizer 契约映射到 LionIAM /v1/authz/authorize。
type Authorizer struct {
	Client *Client
}

func NewAuthorizer(client *Client) *Authorizer {
	return &Authorizer{Client: client}
}

var _ core.Authorizer = (*Authorizer)(nil)

func (a *Authorizer) Authorize(ctx context.Context, request core.AuthzRequest) (core.Decision, error) {
	mapped, err := mapRequest(request)
	if err != nil {
		return core.Decision{}, err
	}
	if a == nil || a.Client == nil {
		return core.Decision{}, core.ErrAuthorizationUnavailable
	}
	decision, err := a.Client.Authorize(ctx, mapped)
	if err != nil {
		return core.Decision{}, fmt.Errorf("%w: %v", core.ErrAuthorizationUnavailable, err)
	}
	return mapDecision(decision), nil
}

func (a *Authorizer) BatchAuthorize(ctx context.Context, requests []core.AuthzRequest) ([]core.Decision, error) {
	if a == nil || a.Client == nil {
		return nil, core.ErrAuthorizationUnavailable
	}
	mapped := make([]AuthorizeRequest, 0, len(requests))
	for _, request := range requests {
		item, err := mapRequest(request)
		if err != nil {
			return nil, err
		}
		mapped = append(mapped, item)
	}
	decisions, err := a.Client.BatchAuthorize(ctx, mapped)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrAuthorizationUnavailable, err)
	}
	result := make([]core.Decision, 0, len(decisions))
	for _, decision := range decisions {
		result = append(result, mapDecision(decision))
	}
	return result, nil
}

func mapRequest(request core.AuthzRequest) (AuthorizeRequest, error) {
	if request.Subject.Type != "" && request.Subject.Type != "user" {
		return AuthorizeRequest{}, fmt.Errorf("%w: subject_type %q is not supported by v1 authorize",
			core.ErrPolicyInvalid, request.Subject.Type)
	}
	tenantID := request.Subject.TenantID
	if request.Resource.TenantID != "" {
		if tenantID != "" && tenantID != request.Resource.TenantID {
			return AuthorizeRequest{}, core.ErrTenantForbidden
		}
		tenantID = request.Resource.TenantID
	}
	if tenantID == "" {
		return AuthorizeRequest{}, core.ErrTenantRequired
	}
	return AuthorizeRequest{
		TenantID: tenantID,
		Resource: Resource{Type: request.Resource.Type, ID: request.Resource.ID, Attributes: request.Resource.Attributes},
		Action:   request.Action,
		Context:  request.Context,
	}, nil
}

func mapDecision(decision AuthorizeDecision) core.Decision {
	fields := core.FieldSet{}
	if decision.Fields != nil {
		fields.Read = decision.Fields["read"]
		fields.Write = decision.Fields["write"]
	}
	return core.Decision{
		Allow: decision.Allow, Reason: decision.Reason, PolicyVersion: decision.PolicyVersion,
		Scope: core.AccessScope{
			TenantID: decision.Scope.TenantID, OwnerIDs: decision.Scope.OwnerIDs,
			ResourceIDs: decision.Scope.ResourceIDs, RowFilter: decision.Scope.RowFilter,
		},
		Fields: fields,
	}
}
