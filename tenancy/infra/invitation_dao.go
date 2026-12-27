// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant invitation read-side DAO adapter for Liongo DDD
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
)

type invitationReader interface {
	FindByID(ctx context.Context, id string) (tenancydomain.Invitation, error)
	List(ctx context.Context, tenantID, status string, limit, offset int) ([]tenancydomain.Invitation, int64, error)
	RoleIDs(ctx context.Context, invitationID string) ([]string, error)
}

// InvitationDAO exposes invitations through Liongo's ReadDAO contract.
type InvitationDAO struct {
	reader invitationReader
}

func NewInvitationDAO(reader invitationReader) *InvitationDAO {
	return &InvitationDAO{reader: reader}
}

var _ dao.ReadDAO[tenancyservice.InvitationDTO] = (*InvitationDAO)(nil)

func (d *InvitationDAO) Find(ctx context.Context, id string) (tenancyservice.InvitationDTO, error) {
	if d == nil || d.reader == nil {
		return tenancyservice.InvitationDTO{}, errors.New("invitation dao: reader is missing")
	}
	invitation, err := d.reader.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, tenancydomain.ErrNotFound) {
			return tenancyservice.InvitationDTO{}, dao.ErrNotFound
		}
		return tenancyservice.InvitationDTO{}, err
	}
	roleIDs, err := d.reader.RoleIDs(ctx, invitation.ID)
	if err != nil {
		return tenancyservice.InvitationDTO{}, err
	}
	return tenancyservice.InvitationDTOFrom(tenancydomain.InvitationView{Invitation: invitation, RoleIDs: roleIDs}), nil
}

func (d *InvitationDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[tenancyservice.InvitationDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[tenancyservice.InvitationDTO]{}, errors.New("invitation dao: reader is missing")
	}
	page := query.Page.Normalize(20, 100)
	tenantID, _ := query.Filters["tenant_id"].(string)
	status, _ := query.Filters["status"].(string)
	invitations, total, err := d.reader.List(ctx, tenantID, status, page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[tenancyservice.InvitationDTO]{}, err
	}
	items := make([]tenancyservice.InvitationDTO, 0, len(invitations))
	for _, invitation := range invitations {
		roleIDs, err := d.reader.RoleIDs(ctx, invitation.ID)
		if err != nil {
			return dto.PageResult[tenancyservice.InvitationDTO]{}, err
		}
		items = append(items, tenancyservice.InvitationDTOFrom(tenancydomain.InvitationView{Invitation: invitation, RoleIDs: roleIDs}))
	}
	return dto.PageResult[tenancyservice.InvitationDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}
