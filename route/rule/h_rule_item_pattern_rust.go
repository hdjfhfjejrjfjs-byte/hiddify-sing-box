package rule

import (
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/rustffi"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
)

var (
	_ RuleItem = (*DomainRegexItem)(nil)
	_ RuleItem = (*DomainKeywordItem)(nil)
	_ RuleItem = (*ProcessPathRegexItem)(nil)
	_ RuleItem = (*PackageNameRegexItem)(nil)
)

func formatRegexDescription(prefix string, expressions []string) string {
	description := prefix
	eLen := len(expressions)
	if eLen == 1 {
		description += expressions[0]
	} else if eLen > 3 {
		description += F.ToString("[", strings.Join(expressions[:3], " "), "]")
	} else {
		description += F.ToString("[", strings.Join(expressions, " "), "]")
	}
	return description
}

type DomainRegexItem struct {
	matcher     *rustffi.RegexSetMatcher
	description string
}

func NewDomainRegexItem(expressions []string) (*DomainRegexItem, error) {
	matcher, badIdx, err := rustffi.NewRegexSetMatcher(expressions)
	if err != nil {
		return nil, E.Cause(err, "parse expression ", badIdx)
	}
	return &DomainRegexItem{
		matcher:     matcher,
		description: formatRegexDescription("domain_regex=", expressions),
	}, nil
}

func (r *DomainRegexItem) Match(metadata *adapter.InboundContext) bool {
	var domainHost string
	if metadata.Domain != "" {
		domainHost = metadata.Domain
	} else {
		domainHost = metadata.Destination.Fqdn
	}
	if domainHost == "" {
		return false
	}
	return r.matcher.Match(domainHost, true)
}

func (r *DomainRegexItem) String() string {
	return r.description
}

type DomainKeywordItem struct {
	keywords []string
	matcher  *rustffi.KeywordMatcher
}

func NewDomainKeywordItem(keywords []string) *DomainKeywordItem {
	return &DomainKeywordItem{
		keywords: keywords,
		matcher:  rustffi.NewKeywordMatcher(keywords),
	}
}

func (r *DomainKeywordItem) Match(metadata *adapter.InboundContext) bool {
	var domainHost string
	if metadata.Domain != "" {
		domainHost = metadata.Domain
	} else {
		domainHost = metadata.Destination.Fqdn
	}
	if domainHost == "" {
		return false
	}
	return r.matcher.MatchLower(domainHost)
}

func (r *DomainKeywordItem) String() string {
	kLen := len(r.keywords)
	if kLen == 1 {
		return "domain_keyword=" + r.keywords[0]
	} else if kLen > 3 {
		return "domain_keyword=[" + strings.Join(r.keywords[:3], " ") + "...]"
	} else {
		return "domain_keyword=[" + strings.Join(r.keywords, " ") + "]"
	}
}

type ProcessPathRegexItem struct {
	matcher     *rustffi.RegexSetMatcher
	description string
}

func NewProcessPathRegexItem(expressions []string) (*ProcessPathRegexItem, error) {
	matcher, badIdx, err := rustffi.NewRegexSetMatcher(expressions)
	if err != nil {
		return nil, E.Cause(err, "parse expression ", badIdx)
	}
	return &ProcessPathRegexItem{
		matcher:     matcher,
		description: formatRegexDescription("process_path_regex=", expressions),
	}, nil
}

func (r *ProcessPathRegexItem) Match(metadata *adapter.InboundContext) bool {
	if metadata.ProcessInfo == nil || len(metadata.ProcessInfo.ProcessPaths) == 0 {
		return false
	}
	return r.matcher.MatchAny(metadata.ProcessInfo.ProcessPaths)
}

func (r *ProcessPathRegexItem) String() string {
	return r.description
}

type PackageNameRegexItem struct {
	matcher     *rustffi.RegexSetMatcher
	description string
}

func NewPackageNameRegexItem(expressions []string) (*PackageNameRegexItem, error) {
	matcher, badIdx, err := rustffi.NewRegexSetMatcher(expressions)
	if err != nil {
		return nil, E.Cause(err, "parse expression ", badIdx)
	}
	return &PackageNameRegexItem{
		matcher:     matcher,
		description: formatRegexDescription("package_name_regex=", expressions),
	}, nil
}

func (r *PackageNameRegexItem) Match(metadata *adapter.InboundContext) bool {
	if metadata.ProcessInfo == nil || len(metadata.ProcessInfo.PackageNames) == 0 {
		return false
	}
	return r.matcher.MatchAny(metadata.ProcessInfo.PackageNames)
}

func (r *PackageNameRegexItem) String() string {
	return r.description
}
