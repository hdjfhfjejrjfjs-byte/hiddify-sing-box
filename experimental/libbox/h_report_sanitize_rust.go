package libbox

import (
	"path/filepath"
	"strings"

	"github.com/sagernet/sing-box/hiddify/rustffi"
)

func sensitiveReportFile(name string) bool {
	return name == "configuration.json" || strings.HasSuffix(name, ".connections.json")
}

func textReportFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".log", ".txt", ".json":
		return true
	}
	return false
}

func sanitizeReportText(content []byte) []byte {
	return rustffi.SanitizeReportText(content)
}
