package rule

import (
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func TestH_PatternRuleItemsRust(t *testing.T) {
	t.Run("domain_regex", func(t *testing.T) {
		item, err := NewDomainRegexItem([]string{`^api\..*\.example\.com$`, `\.cn$`})
		if err != nil {
			t.Fatalf("NewDomainRegexItem: %v", err)
		}
		if item.String() != `domain_regex=[^api\..*\.example\.com$ \.cn$]` {
			t.Fatalf("unexpected String: %q", item.String())
		}
		if !item.Match(&adapter.InboundContext{Domain: "API.v1.EXAMPLE.COM"}) {
			t.Fatal("expected match for upper-cased domain")
		}
		if !item.Match(&adapter.InboundContext{Destination: M.Socksaddr{Fqdn: "test.CN"}}) {
			t.Fatal("expected match for destination fqdn")
		}
		if item.Match(&adapter.InboundContext{Domain: "example.org"}) {
			t.Fatal("unexpected match")
		}
		if item.Match(&adapter.InboundContext{}) {
			t.Fatal("empty domain should not match")
		}
		_, err = NewDomainRegexItem([]string{"ok", "[bad"})
		if err == nil || !strings.Contains(err.Error(), "parse expression 1") {
			t.Fatalf("expected parse expression 1 error, got %v", err)
		}
	})

	t.Run("domain_keyword", func(t *testing.T) {
		item := NewDomainKeywordItem([]string{"google", "youtube", "cdn", "extra"})
		if item.String() != "domain_keyword=[google youtube cdn...]" {
			t.Fatalf("unexpected String: %q", item.String())
		}
		if !item.Match(&adapter.InboundContext{Domain: "WWW.GOOGLE.COM"}) {
			t.Fatal("expected google match")
		}
		if item.Match(&adapter.InboundContext{Domain: "example.org"}) {
			t.Fatal("unexpected match")
		}
		if item.Match(&adapter.InboundContext{}) {
			t.Fatal("empty domain should not match")
		}
		emptyKw := NewDomainKeywordItem([]string{""})
		if !emptyKw.Match(&adapter.InboundContext{Domain: "anything.test"}) {
			t.Fatal("empty keyword should match non-empty domain")
		}
	})

	t.Run("process_path_regex", func(t *testing.T) {
		item, err := NewProcessPathRegexItem([]string{`^/usr/local/bin/curl$`})
		if err != nil {
			t.Fatalf("NewProcessPathRegexItem: %v", err)
		}
		if item.String() != `process_path_regex=^/usr/local/bin/curl$` {
			t.Fatalf("unexpected String: %q", item.String())
		}
		if item.Match(&adapter.InboundContext{}) {
			t.Fatal("nil ProcessInfo should not match")
		}
		if !item.Match(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{ProcessPaths: []string{"/bin/sh", "/usr/local/bin/curl"}}}) {
			t.Fatal("expected match on second path")
		}
		if item.Match(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{ProcessPaths: []string{"/USR/LOCAL/BIN/CURL"}}}) {
			t.Fatal("process path regex should remain case-sensitive")
		}
	})

	t.Run("package_name_regex", func(t *testing.T) {
		item, err := NewPackageNameRegexItem([]string{`^com\.example\.app$`})
		if err != nil {
			t.Fatalf("NewPackageNameRegexItem: %v", err)
		}
		if !item.Match(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"org.other", "com.example.app"}}}) {
			t.Fatal("expected match on package name")
		}
		if item.Match(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"com.example.other"}}}) {
			t.Fatal("unexpected package name match")
		}
	})
}
