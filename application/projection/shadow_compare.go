// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Shadow history comparison report
// +----------------------------------------------------------------------
package projection

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"

	"github.com/darkerjoe/lioniam/application/domain"
)

// CurrentHistoryReader reads the production history read model for comparison.
type CurrentHistoryReader interface {
	ListAll(ctx context.Context, limit, offset int) ([]domain.EventHistoryRecord, int64, error)
}

// ShadowFieldDiff identifies a changed field for one event.
type ShadowFieldDiff struct {
	EventID string   `json:"event_id"`
	Fields  []string `json:"fields"`
}

// ShadowReport is the result of comparing a shadow projection with production
// domain_event_history.
type ShadowReport struct {
	ShadowEvents  int               `json:"shadow_events"`
	CurrentEvents int               `json:"current_events"`
	Missing       []string          `json:"missing"`
	Extra         []string          `json:"extra"`
	Changed       []ShadowFieldDiff `json:"changed"`
}

// HasDiff reports whether shadow and current history differ.
func (r ShadowReport) HasDiff() bool {
	return len(r.Missing) > 0 || len(r.Extra) > 0 || len(r.Changed) > 0
}

// CompareShadowHistory compares shadow records against the current history
// reader. ProjectedAt is intentionally ignored because it records processing
// time rather than domain event content.
func CompareShadowHistory(ctx context.Context, current CurrentHistoryReader, shadow []domain.EventHistoryRecord, pageSize int) (ShadowReport, error) {
	if current == nil {
		return ShadowReport{}, fmt.Errorf("shadow compare: current history reader is nil")
	}
	if pageSize <= 0 {
		pageSize = 500
	}
	currentItems, err := ReadAllHistory(ctx, current, pageSize)
	if err != nil {
		return ShadowReport{}, err
	}
	currentRecords := make(map[string]domain.EventHistoryRecord, len(currentItems))
	for _, item := range currentItems {
		currentRecords[item.EventID] = item
	}
	shadowRecords := make(map[string]domain.EventHistoryRecord, len(shadow))
	for _, item := range shadow {
		shadowRecords[item.EventID] = item
	}
	report := ShadowReport{ShadowEvents: len(shadowRecords), CurrentEvents: len(currentRecords)}
	for id, shadowRecord := range shadowRecords {
		currentRecord, ok := currentRecords[id]
		if !ok {
			report.Missing = append(report.Missing, id)
			continue
		}
		fields := compareHistoryRecord(shadowRecord, currentRecord)
		if len(fields) > 0 {
			report.Changed = append(report.Changed, ShadowFieldDiff{EventID: id, Fields: fields})
		}
	}
	for id := range currentRecords {
		if _, ok := shadowRecords[id]; !ok {
			report.Extra = append(report.Extra, id)
		}
	}
	sort.Strings(report.Missing)
	sort.Strings(report.Extra)
	sort.Slice(report.Changed, func(i, j int) bool { return report.Changed[i].EventID < report.Changed[j].EventID })
	return report, nil
}

// ReadAllHistory pages a history reader into memory. It is used by shadow
// comparison and CLI reporting; batch size controls database round trips.
func ReadAllHistory(ctx context.Context, reader CurrentHistoryReader, pageSize int) ([]domain.EventHistoryRecord, error) {
	if reader == nil {
		return nil, fmt.Errorf("shadow compare: history reader is nil")
	}
	if pageSize <= 0 {
		pageSize = 500
	}
	result := make([]domain.EventHistoryRecord, 0)
	offset := 0
	for {
		items, total, err := reader.ListAll(ctx, pageSize, offset)
		if err != nil {
			return nil, err
		}
		result = append(result, items...)
		offset += len(items)
		if len(items) == 0 || int64(offset) >= total {
			break
		}
	}
	return result, nil
}

func compareHistoryRecord(left, right domain.EventHistoryRecord) []string {
	fields := make([]string, 0)
	if left.AggregateType != right.AggregateType {
		fields = append(fields, "aggregate_type")
	}
	if left.AggregateID != right.AggregateID {
		fields = append(fields, "aggregate_id")
	}
	if left.EventType != right.EventType {
		fields = append(fields, "event_type")
	}
	if !left.OccurredAt.Equal(right.OccurredAt) {
		fields = append(fields, "occurred_at")
	}
	if !equalJSON(left.Payload, right.Payload) {
		fields = append(fields, "payload")
	}
	return fields
}

func equalJSON(left, right []byte) bool {
	if len(left) == 0 || len(right) == 0 {
		return len(left) == len(right)
	}
	var leftValue, rightValue any
	if json.Unmarshal(left, &leftValue) != nil || json.Unmarshal(right, &rightValue) != nil {
		return string(left) == string(right)
	}
	return reflect.DeepEqual(leftValue, rightValue)
}
