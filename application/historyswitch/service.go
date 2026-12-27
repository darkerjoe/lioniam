// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: History read-model backfill for staged production switch
// +----------------------------------------------------------------------
package historyswitch

import (
	"context"
	"fmt"

	"github.com/darkerjoe/lioniam/application/projection"
)

// Reader pages an existing history read model.
type Reader = projection.CurrentHistoryReader

// Writer records history rows idempotently.
type Writer = projection.HistoryRecorder

// Backfill copies all source history records into target in pages. It is
// idempotent because target Record implementations use ON CONFLICT DO NOTHING.
func Backfill(ctx context.Context, source Reader, target Writer, pageSize int) (int, error) {
	if source == nil || target == nil {
		return 0, fmt.Errorf("history switch: source and target are required")
	}
	if pageSize <= 0 {
		pageSize = 500
	}
	processed := 0
	offset := 0
	for {
		items, total, err := source.ListAll(ctx, pageSize, offset)
		if err != nil {
			return processed, err
		}
		for _, item := range items {
			if err := target.Record(ctx, item); err != nil {
				return processed, err
			}
			processed++
		}
		offset += len(items)
		if len(items) == 0 || int64(offset) >= total {
			break
		}
	}
	return processed, nil
}
