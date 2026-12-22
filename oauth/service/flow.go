// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 认证前端授权流程上下文服务（M2/M3 边界）
// +----------------------------------------------------------------------
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// ErrFlowNotFound 表示授权请求不存在、已过期或不可用。
var ErrFlowNotFound = errors.New("oauth flow: not found")

// FlowRecord 是 FlowStore 返回的原始记录。
type FlowRecord struct {
	RequestID   string
	AppID       string
	AppSlug     string
	AppName     string
	BrandingRaw []byte
	Scopes      []string
	ExpiresAt   time.Time
}

// Flow 是认证前端可见的安全流程上下文。
type Flow struct {
	RequestID string
	AppID     string
	AppSlug   string
	AppName   string
	Branding  map[string]any
	Scopes    []string
	ExpiresAt time.Time
}

// FlowStore 读取未过期的授权请求与应用品牌字段。
type FlowStore interface {
	FindFlow(ctx context.Context, requestID string, now time.Time) (FlowRecord, error)
}

// FlowService 提供认证前端流程上下文。
type FlowService struct {
	store FlowStore
}

// NewFlowService 创建流程上下文服务。
func NewFlowService(store FlowStore) (*FlowService, error) {
	if store == nil {
		return nil, fmt.Errorf("oauth flow: store is required")
	}
	return &FlowService{store: store}, nil
}

// Get 返回授权请求的受控品牌字段与流程上下文。
func (s *FlowService) Get(ctx context.Context, requestID string, now time.Time) (Flow, error) {
	if _, err := uuid.Parse(requestID); err != nil {
		return Flow{}, ErrFlowNotFound
	}
	record, err := s.store.FindFlow(ctx, requestID, now)
	if err != nil {
		if errors.Is(err, ErrFlowNotFound) {
			return Flow{}, err
		}
		return Flow{}, err
	}
	return Flow{
		RequestID: record.RequestID, AppID: record.AppID, AppSlug: record.AppSlug, AppName: record.AppName,
		Branding: sanitizeBranding(record.BrandingRaw), Scopes: record.Scopes, ExpiresAt: record.ExpiresAt,
	}, nil
}

func sanitizeBranding(raw []byte) map[string]any {
	result := map[string]any{}
	if len(raw) == 0 {
		return result
	}
	var input map[string]any
	if json.Unmarshal(raw, &input) != nil {
		return result
	}
	allowed := map[string]bool{
		"logo_url": true, "primary_color": true, "display_name": true,
		"terms_url": true, "privacy_url": true,
	}
	for key, value := range input {
		if !allowed[key] {
			continue
		}
		if text, ok := value.(string); ok {
			result[key] = text
		}
	}
	return result
}
