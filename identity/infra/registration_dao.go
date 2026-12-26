// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Registration read-side DAO adapter for Liongo DDD contracts
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
)

type registrationReader interface {
	FindByID(ctx context.Context, id string) (identitydomain.RegistrationRequest, error)
	List(ctx context.Context, status, tenantID string, limit, offset int) ([]identitydomain.RegistrationRequest, int64, error)
}

// RegistrationDAO exposes registration requests through Liongo's ReadDAO.
type RegistrationDAO struct {
	reader registrationReader
}

func NewRegistrationDAO(reader registrationReader) *RegistrationDAO {
	return &RegistrationDAO{reader: reader}
}

var _ dao.ReadDAO[identityservice.RegistrationRequestDTO] = (*RegistrationDAO)(nil)

func (d *RegistrationDAO) Find(ctx context.Context, id string) (identityservice.RegistrationRequestDTO, error) {
	if d == nil || d.reader == nil {
		return identityservice.RegistrationRequestDTO{}, errors.New("registration dao: reader is missing")
	}
	request, err := d.reader.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, identitydomain.ErrNotFound) {
			return identityservice.RegistrationRequestDTO{}, dao.ErrNotFound
		}
		return identityservice.RegistrationRequestDTO{}, err
	}
	return identityservice.RegistrationDTOFrom(request), nil
}

func (d *RegistrationDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[identityservice.RegistrationRequestDTO], error) {
	if d == nil || d.reader == nil {
		return dto.PageResult[identityservice.RegistrationRequestDTO]{}, errors.New("registration dao: reader is missing")
	}
	page := query.Page.Normalize(20, 100)
	status, _ := query.Filters["status"].(string)
	tenantID, _ := query.Filters["tenant_id"].(string)
	requests, total, err := d.reader.List(ctx, status, tenantID, page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[identityservice.RegistrationRequestDTO]{}, err
	}
	items := make([]identityservice.RegistrationRequestDTO, 0, len(requests))
	for _, request := range requests {
		items = append(items, identityservice.RegistrationDTOFrom(request))
	}
	return dto.PageResult[identityservice.RegistrationRequestDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}
