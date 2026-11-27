package monitoring

import (
	"context"
	"slices"
	"sync"

	"github.com/sagernet/sing-box/adapter"
)

// MemberCheckFunc verifies that a leaf outbound can carry the traffic of a dependent consumer
// (such as WARP over a proxy group) before a green URL-test delay is published.
type MemberCheckFunc func(ctx context.Context, outbound adapter.Outbound) error

type registeredMemberCheck struct {
	id       uint64
	groupTag string
	check    MemberCheckFunc
}

// RegisterGroupMemberCheck registers check for every leaf outbound belonging (directly or through
// nested groups, or by direct tag match) to groupTag. Calling the returned function removes the
// registration.
func (m *OutboundMonitoring) RegisterGroupMemberCheck(groupTag string, check MemberCheckFunc) func() {
	if m == nil || check == nil {
		return func() {}
	}
	m.memberCheckAccess.Lock()
	m.memberCheckSeq++
	id := m.memberCheckSeq
	m.memberChecks = append(m.memberChecks, registeredMemberCheck{
		id:       id,
		groupTag: groupTag,
		check:    check,
	})
	m.memberCheckAccess.Unlock()

	return sync.OnceFunc(func() {
		m.memberCheckAccess.Lock()
		defer m.memberCheckAccess.Unlock()
		m.memberChecks = slices.DeleteFunc(m.memberChecks, func(entry registeredMemberCheck) bool {
			return entry.id == id
		})
	})
}

// verifyGroupMember runs every registered MemberCheckFunc whose target group (or direct tag)
// transitively contains tag. Outbound groups themselves are never checked directly.
func (m *OutboundMonitoring) verifyGroupMember(ctx context.Context, tag string, out adapter.Outbound) error {
	if m == nil || out == nil {
		return nil
	}
	if _, isGroup := out.(adapter.OutboundGroup); isGroup {
		return nil
	}
	m.memberCheckAccess.RLock()
	if len(m.memberChecks) == 0 {
		m.memberCheckAccess.RUnlock()
		return nil
	}
	checks := slices.Clone(m.memberChecks)
	m.memberCheckAccess.RUnlock()

	reg := m.reg()
	for _, entry := range checks {
		if !groupContainsMember(reg, entry.groupTag, tag) {
			continue
		}
		if err := entry.check(ctx, out); err != nil {
			return err
		}
	}
	return nil
}

// groupContainsMember reports whether groupTag equals memberTag or names a registered group that
// contains memberTag directly or through nested sub-groups within maxGroupDepth levels.
func groupContainsMember(reg *monitoringRegistry, groupTag string, memberTag string) bool {
	if groupTag == memberTag {
		return true
	}
	if reg == nil {
		return false
	}
	grp, ok := reg.groups[groupTag]
	if !ok {
		return false
	}
	if _, ok := grp.outbounds[memberTag]; ok {
		return true
	}
	visited := map[string]bool{groupTag: true}
	frontier := make([]string, 0, len(grp.outbounds))
	for child := range grp.outbounds {
		if _, isSubGroup := reg.groups[child]; isSubGroup && !visited[child] {
			visited[child] = true
			frontier = append(frontier, child)
		}
	}
	for depth := 1; depth < maxGroupDepth && len(frontier) > 0; depth++ {
		var next []string
		for _, subTag := range frontier {
			subGrp := reg.groups[subTag]
			if subGrp == nil {
				continue
			}
			if _, ok := subGrp.outbounds[memberTag]; ok {
				return true
			}
			for child := range subGrp.outbounds {
				if _, isSubGroup := reg.groups[child]; isSubGroup && !visited[child] {
					visited[child] = true
					next = append(next, child)
				}
			}
		}
		frontier = next
	}
	return false
}
