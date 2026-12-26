// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用凭据创建、退役与撤销用例（M3）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/darkerjoe/liongo/ddd/domain/event"
	"github.com/darkerjoe/lioniam/application/domain"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	"github.com/darkerjoe/lioniam/platform/crypto"
	"github.com/darkerjoe/lioniam/platform/ids"
)

type SecretView struct {
	ID              string
	AppID           string
	SecretPrefix    string
	Status          domain.SecretStatus
	CreatedAt       time.Time
	ExpiresAt       *time.Time
	RetiredAt       *time.Time
	CreatedByUserID string
}

type CreatedSecret struct {
	Secret    SecretView
	RawSecret string
}

func secretView(secret domain.AppSecret) SecretView {
	return SecretView{
		ID: secret.ID, AppID: secret.AppID, SecretPrefix: secret.SecretPrefix, Status: secret.Status,
		CreatedAt: secret.CreatedAt, ExpiresAt: secret.ExpiresAt, RetiredAt: secret.RetiredAt,
		CreatedByUserID: secret.CreatedByUserID,
	}
}

func (s *Service) CreateSecret(ctx context.Context, appID, actorUserID string) (CreatedSecret, error) {
	app, err := s.FindByID(ctx, appID)
	if err != nil {
		return CreatedSecret{}, err
	}
	if app.ClientType() != domain.ClientConfidential {
		return CreatedSecret{}, fmt.Errorf("public applications do not have app secrets")
	}
	raw, prefix, err := crypto.GenerateAppSecret()
	if err != nil {
		return CreatedSecret{}, err
	}
	id, err := ids.New()
	if err != nil {
		return CreatedSecret{}, err
	}
	now := s.now()
	secret := domain.AppSecret{
		ID: id, AppID: app.AppID(), SecretPrefix: prefix,
		SecretHash: crypto.HashAppSecret(raw, s.opts.SecretPepper), Status: domain.SecretActive,
		CreatedAt: now, CreatedByUserID: actorUserID,
	}
	if err := s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if s.opts.Secrets == nil {
			return fmt.Errorf("application service: secret repository is required")
		}
		if err := s.opts.Secrets.Create(txCtx, secret); err != nil {
			return err
		}
		if err := s.enqueueDomainEvents(txCtx, "application", app.AppID(), []event.Event{
			domain.NewApplicationSecretCreatedEvent(app.AppID(), secret.ID, secret.SecretPrefix, secret.Status, now),
		}, actorUserID); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"app_id": app.AppID(), "secret_prefix": prefix})
		if err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: app.AppID(), ActorType: actorType(actorUserID), ActorID: actorUserID,
			Action: "application.secret.created", TargetType: "app_secret", TargetID: secret.ID,
			Result: "success", Metadata: metadata,
		})
	}); err != nil {
		return CreatedSecret{}, err
	}
	return CreatedSecret{Secret: secretView(secret), RawSecret: raw}, nil
}

func (s *Service) ListSecrets(ctx context.Context, appID string) ([]SecretView, error) {
	if _, err := s.FindByID(ctx, appID); err != nil {
		return nil, err
	}
	if s.opts.Secrets == nil {
		return nil, fmt.Errorf("application service: secret repository is required")
	}
	secrets, err := s.opts.Secrets.ListByAppID(ctx, appID)
	if err != nil {
		return nil, err
	}
	result := make([]SecretView, 0, len(secrets))
	for _, secret := range secrets {
		result = append(result, secretView(secret))
	}
	return result, nil
}

func (s *Service) RetireSecret(ctx context.Context, appID, secretID, actorUserID string) error {
	if s.opts.Secrets == nil {
		return fmt.Errorf("application service: secret repository is required")
	}
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if _, err := s.FindByID(txCtx, appID); err != nil {
			return err
		}
		secret, err := s.opts.Secrets.FindByID(txCtx, appID, secretID)
		if err != nil {
			return err
		}
		if secret.Status != domain.SecretActive {
			return fmt.Errorf("%w: app secret is %s", domain.ErrInvalidState, secret.Status)
		}
		now := s.now()
		if err := s.opts.Secrets.Retire(txCtx, appID, secretID, now); err != nil {
			return err
		}
		if err := s.enqueueDomainEvents(txCtx, "application", appID, []event.Event{
			domain.NewApplicationSecretRetiredEvent(appID, secretID, secret.SecretPrefix, domain.SecretRetired, now),
		}, actorUserID); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"app_id": appID, "secret_prefix": secret.SecretPrefix})
		if err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: appID, ActorType: actorType(actorUserID), ActorID: actorUserID,
			Action: "application.secret.retired", TargetType: "app_secret", TargetID: secretID,
			Result: "success", Metadata: metadata,
		})
	})
}

func (s *Service) RevokeSecret(ctx context.Context, appID, secretID, actorUserID string) error {
	if s.opts.Secrets == nil {
		return fmt.Errorf("application service: secret repository is required")
	}
	return s.opts.Tx.WithTx(ctx, func(txCtx context.Context) error {
		if _, err := s.FindByID(txCtx, appID); err != nil {
			return err
		}
		secret, err := s.opts.Secrets.FindByID(txCtx, appID, secretID)
		if err != nil {
			return err
		}
		if secret.Status == domain.SecretRevoked {
			return nil
		}
		now := s.now()
		if err := s.opts.Secrets.Revoke(txCtx, appID, secretID, now); err != nil {
			return err
		}
		if err := s.enqueueDomainEvents(txCtx, "application", appID, []event.Event{
			domain.NewApplicationSecretRevokedEvent(appID, secretID, secret.SecretPrefix, domain.SecretRevoked, now),
		}, actorUserID); err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"app_id": appID, "secret_prefix": secret.SecretPrefix})
		if err != nil {
			return err
		}
		return s.recordAudit(txCtx, auditdomain.AuditEvent{
			AppID: appID, ActorType: actorType(actorUserID), ActorID: actorUserID,
			Action: "application.secret.revoked", TargetType: "app_secret", TargetID: secretID,
			Result: "success", Metadata: metadata,
		})
	})
}
