// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: History backfill tests
// +----------------------------------------------------------------------
package historyswitch

import (
	"context"
	"testing"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
)

type fakeHistory struct {
	records []applicationdomain.EventHistoryRecord
}

func (f *fakeHistory) ListAll(context.Context, int, int) ([]applicationdomain.EventHistoryRecord, int64, error) {
	return f.records, int64(len(f.records)), nil
}

func (f *fakeHistory) Record(_ context.Context, record applicationdomain.EventHistoryRecord) error {
	f.records = append(f.records, record)
	return nil
}

func TestBackfillCopiesHistory(t *testing.T) {
	source := &fakeHistory{records: []applicationdomain.EventHistoryRecord{{EventID: "event-1"}}}
	target := &fakeHistory{}
	count, err := Backfill(context.Background(), source, target, 10)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || len(target.records) != 1 || target.records[0].EventID != "event-1" {
		t.Fatalf("count=%d target=%+v", count, target.records)
	}
}
