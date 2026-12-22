package nex

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/PretendoNetwork/nex-go/v2/types"

	"github.com/Protarium-Network/DD-COM-nex/globals"
)

const (
	// A client controls the size and number of reports it sends, so both are capped.
	maxReportSize       = 64 * 1024
	maxReportsPerPlayer = 50
)

// CreateReportDBRecord stores a report sent by a console to
// reports/<pid>-<report id>-<unix time>.bin (directory: PN_DD_COM_REPORTS_DIR).
//
// File names are built only from numeric values, never from the report
// content. Reports are best-effort: a failure is logged and never returned,
// so it cannot break the client's connection.
func CreateReportDBRecord(pid types.PID, reportID types.UInt32, report types.QBuffer) error {
	data := []byte(report)

	if len(data) > maxReportSize {
		globals.Logger.Warningf("Report from PID %d is too large (%d bytes), dropped", uint64(pid), len(data))
		return nil
	}

	dir := os.Getenv("PN_DD_REPORTS_DIR")
	if dir == "" {
		dir = "reports"
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		globals.Logger.Errorf("Failed to create reports directory: %v", err)
		return nil
	}

	existing, _ := filepath.Glob(filepath.Join(dir, fmt.Sprintf("%d-*.bin", uint64(pid))))
	if len(existing) >= maxReportsPerPlayer {
		globals.Logger.Warningf("PID %d reached the report limit (%d), report dropped", uint64(pid), maxReportsPerPlayer)
		return nil
	}

	name := fmt.Sprintf("%d-%d-%d.bin", uint64(pid), uint32(reportID), time.Now().Unix())
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o640); err != nil {
		globals.Logger.Errorf("Failed to save report %s: %v", name, err)
	}

	return nil
}
