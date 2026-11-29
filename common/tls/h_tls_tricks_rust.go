package tls

import (
	"github.com/sagernet/sing-box/hiddify/rustffi"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type tlsTricks struct {
	mixedCaseSNI bool
	padding      bool
	paddingMin   int
	paddingMax   int
}

const maxTLSTricksPadding = 16000

func parseTLSTricks(logger logger.ContextLogger, options *option.TLSTricksOptions, uTLS bool) (*tlsTricks, error) {
	if options == nil {
		return nil, nil
	}
	tricks := &tlsTricks{mixedCaseSNI: options.MixedCaseSNI}
	switch options.PaddingMode {
	case "random", "":
		if options.PaddingSize == "" {
			if options.PaddingMode == "random" {
				return nil, E.New("tls_tricks: padding_mode random needs a padding_size, such as \"100-200\"")
			}
			break
		}
		from, to, err := parseTLSTricksRange(options.PaddingSize)
		if err != nil {
			return nil, E.Cause(err, "tls_tricks: invalid padding_size")
		}
		if !uTLS {
			logger.Warn("tls_tricks: padding needs uTLS, ignored")
			break
		}
		tricks.padding, tricks.paddingMin, tricks.paddingMax = true, from, to
	default:
		logger.Warn("tls_tricks: unsupported padding_mode ", options.PaddingMode, ", ignored")
	}
	if options.PaddingSNI != "" {
		logger.Warn("tls_tricks: padding_sni is not supported, ignored")
	}
	if !tricks.mixedCaseSNI && !tricks.padding {
		return nil, nil
	}
	return tricks, nil
}

func parseTLSTricksRange(value string) (int, int, error) {
	return rustffi.TLSTricksParseRange(value)
}

func (t *tlsTricks) serverName(name string) string {
	if t == nil || !t.mixedCaseSNI {
		return name
	}
	return randomizeCase(name)
}

func (t *tlsTricks) paddingLength() int {
	return rustffi.TLSTricksPaddingLen(t.paddingMin, t.paddingMax)
}

func randomizeCase(name string) string {
	return rustffi.TLSTricksRandomizeSNI(name)
}
