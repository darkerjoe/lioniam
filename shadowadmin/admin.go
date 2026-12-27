// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Liongo ops/admin component for shadow history comparison
// +----------------------------------------------------------------------
package shadowadmin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/liongo/ops/admin"
	applicationinfra "github.com/darkerjoe/lioniam/application/infra"
	"github.com/darkerjoe/lioniam/application/projection"
	shadowservice "github.com/darkerjoe/lioniam/application/shadow"
	auditinfra "github.com/darkerjoe/lioniam/audit/infra"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	ComponentKind = "shadow"
	ComponentName = "history"
	ActionCompare = "compare"
)

// Runner executes one shadow comparison.
type Runner interface {
	Run(ctx context.Context, options shadowservice.Options) (projection.ShadowReport, error)
}

// Service exposes shadow history through the generic ops/admin component.
type Service struct {
	DB     *pgxpool.Pool
	runner Runner
}

// NewService builds a shadow admin service backed by the given database.
func NewService(db *pgxpool.Pool, metrics ...core.Metrics) *Service {
	service := &Service{DB: db}
	if db != nil {
		service.runner = shadowservice.NewService(
			auditinfra.NewOutboxEventStore(db),
			applicationinfra.NewEventHistoryStore(db),
			applicationinfra.NewShadowHistoryStore(db),
			applicationinfra.NewShadowCheckpoints(db),
			metrics...,
		)
	}
	return service
}

var compareSchema = json.RawMessage(`{
  "type": "object",
  "properties": {
    "persist": {"type": "boolean", "description": "Use persistent shadow history and checkpoint"},
    "reset_shadow": {"type": "boolean", "description": "Clear persistent shadow state before running"},
    "batch_size": {"type": "integer", "minimum": 1, "maximum": 1000, "description": "Projector/history page size"}
  },
  "additionalProperties": false
}`)

// Register adds the shadow/history component and its compare action.
func Register(registry *admin.Registry, service *Service) error {
	if registry == nil {
		return errors.New("shadowadmin: registry is nil")
	}
	if service == nil {
		return errors.New("shadowadmin: service is nil")
	}
	component := admin.Component{
		Kind: ComponentKind, Name: ComponentName,
		Description: "Read-only outbox shadow history comparison",
		Health: func(context.Context) admin.Health {
			if service.DB == nil {
				return admin.Health{Status: admin.HealthUnhealthy, Checks: []admin.HealthCheck{{Name: "database", Status: admin.HealthUnhealthy, Message: "database is not configured"}}}
			}
			return admin.Health{Status: admin.HealthHealthy, Checks: []admin.HealthCheck{{Name: "database", Status: admin.HealthHealthy}}}
		},
		Status: func(context.Context) (any, error) {
			return map[string]any{
				"action": ActionCompare, "persistent": service.DB != nil,
				"read_only": true,
			}, nil
		},
	}
	if err := registry.RegisterComponent(component); err != nil {
		return err
	}
	return registry.RegisterAction(admin.Action{
		ComponentKind: ComponentKind, ComponentName: ComponentName, Name: ActionCompare,
		Description:  "Compare an outbox shadow projection with domain_event_history",
		ParamsSchema: compareSchema,
		Run: func(ctx context.Context, request admin.ActionRequest) (any, error) {
			options, err := optionsFromParams(request.Params)
			if err != nil {
				return nil, err
			}
			if service.runner == nil {
				return nil, errors.New("shadowadmin: service is not configured")
			}
			report, err := service.runner.Run(ctx, options)
			if err != nil {
				return nil, err
			}
			return report, nil
		},
	})
}

// NewHandler is a convenience for mounting the shadow component on a
// Liongo ops/admin HTTP handler.
func NewHandler(service *Service, options admin.HandlerOptions) (http.Handler, error) {
	registry := admin.NewRegistry()
	if err := Register(registry, service); err != nil {
		return nil, err
	}
	return registry.Handler(options), nil
}

func optionsFromParams(params map[string]any) (shadowservice.Options, error) {
	options := shadowservice.Options{BatchSize: 100}
	if value, ok := params["persist"]; ok {
		persist, ok := value.(bool)
		if !ok {
			return shadowservice.Options{}, errors.New("shadowadmin: persist must be boolean")
		}
		options.Persist = persist
	}
	if value, ok := params["reset_shadow"]; ok {
		reset, ok := value.(bool)
		if !ok {
			return shadowservice.Options{}, errors.New("shadowadmin: reset_shadow must be boolean")
		}
		options.ResetShadow = reset
	}
	if value, ok := params["batch_size"]; ok {
		size, ok := intValue(value)
		if !ok || size < 1 || size > 1000 {
			return shadowservice.Options{}, fmt.Errorf("shadowadmin: batch_size must be an integer in [1,1000]")
		}
		options.BatchSize = size
	}
	if options.ResetShadow && !options.Persist {
		return shadowservice.Options{}, errors.New("shadowadmin: reset_shadow requires persist")
	}
	return options, nil
}

func intValue(value any) (int, bool) {
	switch typed := value.(type) {
	case int:
		return typed, true
	case int64:
		return int(typed), true
	case float64:
		if typed != float64(int(typed)) {
			return 0, false
		}
		return int(typed), true
	case json.Number:
		number, err := typed.Int64()
		return int(number), err == nil
	default:
		return 0, false
	}
}
