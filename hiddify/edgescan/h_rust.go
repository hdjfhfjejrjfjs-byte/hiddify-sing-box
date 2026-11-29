package edgescan

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/hiddify/rating"
	"github.com/sagernet/sing-box/hiddify/rustffi"
)

const (
	DefaultBlockBitsV4 = 24
	DefaultBlockBitsV6 = 48

	setMethodPrefix  = "set/"
	nameMethodPrefix = "sni/"

	maxWalksPerNetwork   = 64
	walkShare            = 0.25
	maxRecordsPerNetwork = 128
	maxBlocksPerNetwork  = 512
	legacyNoiseScore     = rating.Score(3)

	MaxScore                 = rating.Max
	MinScore                 = rating.Min
	RecentScoreFloor         = rating.Score(-5)
	RecentWindow             = 7 * 24 * time.Hour
	FailurePeriod            = time.Hour
	Lifetime                 = 30 * 24 * time.Hour
)

var EndpointPolicy = rating.Policy{
	FailureGap:   FailurePeriod,
	RecentWindow: RecentWindow,
	RecentFloor:  RecentScoreFloor,
}

var errNotCompact = errors.New("not the compact format")

func SetMethod(name string) string        { return setMethodPrefix + name }
func ServerNameMethod(name string) string { return nameMethodPrefix + name }
func NoiseMethod(preset string) string    { return "noise/" + preset }

type Set struct {
	Name        string
	CIDRs       []netip.Prefix
	ServerNames []string
}

type space struct {
	handle     uintptr
	ports      []uint16
	sets       []spaceSet
	blockBits4 int
	blockBits6 int
}

type spaceSet struct {
	parent *space
	idx    int
	name   string
	walk   string
	ranges []netip.Prefix
	sizes  []uint64
	names  []string
	total  uint64
}

func newSpace(sets []Set, ports []uint16, blockBits4, blockBits6 int) *space {
	inSets := make([]rustffi.EdgescanInputSet, len(sets))
	for i, s := range sets {
		inSets[i] = rustffi.EdgescanInputSet{
			Name:        s.Name,
			CIDRs:       s.CIDRs,
			ServerNames: s.ServerNames,
		}
	}
	initRes := rustffi.EdgescanSpaceNew(inSets, ports, blockBits4, blockBits6)
	sp := &space{
		handle:     initRes.Handle,
		ports:      ports,
		blockBits4: initRes.BlockBits4,
		blockBits6: initRes.BlockBits6,
		sets:       make([]spaceSet, len(initRes.Sets)),
	}
	for i, m := range initRes.Sets {
		sp.sets[i] = spaceSet{
			parent: sp,
			idx:    i,
			name:   m.Name,
			walk:   m.Walk,
			ranges: m.Ranges,
			sizes:  m.Sizes,
			names:  m.Names,
			total:  m.Total,
		}
	}
	runtime.SetFinalizer(sp, func(obj *space) {
		rustffi.EdgescanSpaceFree(obj.handle)
	})
	return sp
}

func (s *space) block(address netip.Addr) netip.Prefix {
	address = address.Unmap()
	bits := s.blockBits6
	if address.Is4() {
		bits = s.blockBits4
	}
	prefix, _ := address.Prefix(min(bits, address.BitLen()))
	return prefix
}

func (set *spaceSet) at(index uint64, seed uint64, _ []uint16) (netip.AddrPort, bool) {
	if set.parent == nil || set.parent.handle == 0 {
		return netip.AddrPort{}, false
	}
	ap, ok := rustffi.EdgescanSpaceAt(set.parent.handle, set.idx, index, seed)
	runtime.KeepAlive(set.parent)
	return ap, ok
}

func permute(k, size, seed uint64) uint64 {
	return rustffi.EdgescanPermute(k, size, seed)
}

func pick(n int, score func(i int) rating.Score) int {
	if n <= 1 {
		return 0
	}
	scores := make([]int32, n)
	for i := range n {
		scores[i] = int32(score(i))
	}
	return rustffi.EdgescanPick(scores)
}

type walk struct {
	Seed     uint64
	Next     uint64
	LastUsed time.Time
}

type Record struct {
	rating.Record
	RTT time.Duration `json:"rtt,omitempty"`
}

type Book struct {
	access   sync.Mutex
	networks map[string]*network
}

type network struct {
	LastSeen    time.Time                      `json:"last_seen"`
	Records     map[string]*Record             `json:"records"`
	Walks       map[string]*walk               `json:"walks,omitempty"`
	Blocks      map[netip.Prefix]*rating.Record `json:"-"`
	Methods     map[string]*rating.Record      `json:"methods,omitempty"`
	LegacyNoise string                         `json:"noise,omitempty"`
}

func NewBook() *Book {
	return &Book{networks: make(map[string]*network)}
}

func (b *Book) network(name string, now time.Time) *network {
	n := b.networks[name]
	if n == nil {
		n = &network{}
		b.networks[name] = n
	}
	n.ensureMaps()
	n.LastSeen = now
	return n
}

func (n *network) ensureMaps() {
	if n.Records == nil {
		n.Records = make(map[string]*Record)
	}
	if n.Methods == nil {
		n.Methods = make(map[string]*rating.Record)
	}
	if n.Walks == nil {
		n.Walks = make(map[string]*walk)
	}
	if n.Blocks == nil {
		n.Blocks = make(map[netip.Prefix]*rating.Record)
	}
}

func (b *Book) draw(networkName string, s *space, want int, allowed func(Target) bool, setOf map[Target]string) []Target {
	if len(s.sets) == 0 || want <= 0 {
		return nil
	}
	b.access.Lock()
	defer b.access.Unlock()
	now := time.Now()
	n := b.network(networkName, now)
	methodScore := func(key string) rating.Score {
		if record := n.Methods[key]; record != nil {
			return record.Score
		}
		return 0
	}
	type goodBlock struct {
		prefix netip.Prefix
		score  rating.Score
	}
	goodBlocks := make([][]goodBlock, len(s.sets))
	for block, record := range n.Blocks {
		if record.Score <= 0 {
			continue
		}
		for i := range s.sets {
			for _, prefix := range s.sets[i].ranges {
				if !prefix.Overlaps(block) {
					continue
				}
				narrower := block
				if prefix.Bits() > block.Bits() {
					narrower = prefix
				}
				goodBlocks[i] = append(goodBlocks[i], goodBlock{narrower, record.Score})
			}
		}
	}
	walkOf := func(set *spaceSet) *walk {
		current := n.Walks[set.walk]
		if current == nil {
			current = &walk{Seed: rustffi.EdgescanRandUint64()}
			n.Walks[set.walk] = current
			if len(n.Walks) > maxWalksPerNetwork {
				keys := make([]string, 0, len(n.Walks))
				for key := range n.Walks {
					keys = append(keys, key)
				}
				slices.SortFunc(keys, func(a, b string) int { return n.Walks[a].LastUsed.Compare(n.Walks[b].LastUsed) })
				for _, key := range keys[:len(n.Walks)-maxWalksPerNetwork] {
					if key != set.walk {
						delete(n.Walks, key)
					}
				}
			}
		}
		current.LastUsed = now
		return current
	}
	var drawn []Target
	taken := map[Target]bool{}
	for steps := 0; len(drawn) < want && steps < want*64+len(s.sets); steps++ {
		index := pick(len(s.sets), func(i int) rating.Score { return methodScore(SetMethod(s.sets[i].name)) })
		set := &s.sets[index]
		blocks := goodBlocks[index]
		var addrPort netip.AddrPort
		var weights float64
		for _, block := range blocks {
			weights += block.score.Weight()
		}
		if len(blocks) > 0 && rustffi.EdgescanRandFloat64() >= max(walkShare, 1/(weights+1)) {
			choice := pick(len(blocks), func(i int) rating.Score { return blocks[i].score })
			addrPort = netip.AddrPortFrom(rustffi.EdgescanRandomAddrIn(blocks[choice].prefix), s.ports[rustffi.EdgescanRandUint64()%uint64(len(s.ports))])
		} else {
			current := walkOf(set)
			if current.Next >= set.total {
				current.Next = 0
				current.Seed = rustffi.EdgescanRandUint64()
			}
			var ok bool
			addrPort, ok = set.at(current.Next, current.Seed, s.ports)
			current.Next++
			if !ok {
				continue
			}
			if record := n.Blocks[s.block(addrPort.Addr())]; record != nil && record.Score < 0 && rustffi.EdgescanRandFloat64() >= record.Score.Weight() {
				continue
			}
		}
		name := set.names[pick(len(set.names), func(i int) rating.Score { return methodScore(ServerNameMethod(set.names[i])) })]
		target := Target{AddrPort: addrPort, ServerName: name}
		if taken[target] || !allowed(target) {
			continue
		}
		taken[target] = true
		drawn = append(drawn, target)
		if setOf != nil {
			setOf[target] = set.name
		}
	}
	return drawn
}

func blockRecord(blocks map[netip.Prefix]*rating.Record, block netip.Prefix) *rating.Record {
	record := blocks[block]
	if record == nil {
		record = &rating.Record{}
		blocks[block] = record
	}
	return record
}

func method(methods map[string]*rating.Record, key string) *rating.Record {
	record := methods[key]
	if record == nil {
		record = &rating.Record{}
		methods[key] = record
	}
	return record
}

func (b *Book) MethodSuccess(networkName string, key string, now time.Time) {
	b.access.Lock()
	defer b.access.Unlock()
	method(b.network(networkName, now).Methods, key).Success(now)
}

func (b *Book) BlockSuccess(networkName string, block netip.Prefix, now time.Time) {
	b.access.Lock()
	defer b.access.Unlock()
	blockRecord(b.network(networkName, now).Blocks, block).Success(now)
}

func (b *Book) BlockFailure(networkName string, block netip.Prefix, now time.Time) {
	b.access.Lock()
	defer b.access.Unlock()
	blockRecord(b.network(networkName, now).Blocks, block).Failure(now, EndpointPolicy)
}

func (b *Book) BlockScore(networkName string, block netip.Prefix) rating.Score {
	b.access.Lock()
	defer b.access.Unlock()
	if n := b.networks[networkName]; n != nil {
		if record := n.Blocks[block]; record != nil {
			return record.Score
		}
	}
	return 0
}

func (b *Book) MethodScore(networkName string, methodKey string) (rating.Score, bool) {
	b.access.Lock()
	defer b.access.Unlock()
	if n := b.networks[networkName]; n != nil {
		if record := n.Methods[methodKey]; record != nil {
			return record.Score, true
		}
	}
	return 0, false
}

func (b *Book) OrderMethods(networkName string, methods []string, prior func(method string) rating.Score) []string {
	b.access.Lock()
	defer b.access.Unlock()
	var records map[string]*rating.Record
	if n := b.networks[networkName]; n != nil {
		records = n.Methods
	}
	return rating.Order(methods, func(m string) rating.Score {
		if record := records[m]; record != nil {
			return record.Score
		}
		if prior != nil {
			return prior(m)
		}
		return 0
	})
}

func (b *Book) SettleMethods(networkName string, winner string, failed []string, now time.Time) {
	b.access.Lock()
	defer b.access.Unlock()
	methods := b.network(networkName, now).Methods
	method(methods, winner).Success(now)
	for _, key := range failed {
		if key != winner {
			method(methods, key).Failure(now, EndpointPolicy)
		}
	}
}

func (b *Book) MethodFailure(networkName string, key string, now time.Time) {
	b.access.Lock()
	defer b.access.Unlock()
	method(b.network(networkName, now).Methods, key).Failure(now, EndpointPolicy)
}

func (b *Book) Success(networkName string, addrPort netip.AddrPort, rtt time.Duration, now time.Time) {
	b.SuccessTarget(networkName, Target{AddrPort: addrPort}, rtt, now)
}

func (b *Book) SuccessTarget(networkName string, target Target, rtt time.Duration, now time.Time) {
	b.access.Lock()
	defer b.access.Unlock()
	records := b.network(networkName, now).Records
	key := target.String()
	record := records[key]
	if record == nil {
		record = &Record{}
		records[key] = record
	}
	record.Success(now)
	if rtt > 0 {
		record.RTT = rtt
	}
}

func (b *Book) Failure(networkName string, addrPort netip.AddrPort, now time.Time) {
	b.FailureTarget(networkName, Target{AddrPort: addrPort}, now)
}

func (b *Book) FailureTarget(networkName string, target Target, now time.Time) {
	b.access.Lock()
	defer b.access.Unlock()
	n := b.networks[networkName]
	if n == nil {
		return
	}
	if record := n.Records[target.String()]; record != nil && !record.LastSuccess.IsZero() {
		n.LastSeen = now
		record.Failure(now, EndpointPolicy)
	}
}

func (b *Book) Score(networkName string, addrPort netip.AddrPort) (rating.Score, bool) {
	return b.TargetScore(networkName, Target{AddrPort: addrPort})
}

func (b *Book) TargetScore(networkName string, target Target) (rating.Score, bool) {
	b.access.Lock()
	defer b.access.Unlock()
	if n := b.networks[networkName]; n != nil {
		if record := n.Records[target.String()]; record != nil {
			return record.Score, true
		}
	}
	return 0, false
}

type ranked struct {
	key    string
	record Record
}

func rank(records map[string]*Record) []ranked {
	list := make([]ranked, 0, len(records))
	for key, record := range records {
		list = append(list, ranked{key, *record})
	}
	slices.SortFunc(list, func(a, b ranked) int {
		if c := cmp.Compare(b.record.Score, a.record.Score); c != 0 {
			return c
		}
		if c := cmp.Compare(a.record.RTT, b.record.RTT); c != 0 {
			return c
		}
		return strings.Compare(a.key, b.key)
	})
	return list
}

func (b *Book) Candidates(networkName string) (preferred []netip.AddrPort, last []netip.AddrPort) {
	preferredTargets, lastTargets := b.CandidateTargets(networkName)
	addrPorts := func(targets []Target) []netip.AddrPort {
		var list []netip.AddrPort
		for _, target := range targets {
			if target.ServerName == "" {
				list = append(list, target.AddrPort)
			}
		}
		return list
	}
	return addrPorts(preferredTargets), addrPorts(lastTargets)
}

func (b *Book) CandidateTargets(networkName string) (preferred []Target, last []Target) {
	b.access.Lock()
	defer b.access.Unlock()
	local := map[string]*Record{}
	if n := b.networks[networkName]; n != nil {
		local = n.Records
	}
	parse := func(key string) (Target, bool) {
		target, err := ParseTarget(key)
		return target, err == nil
	}
	for _, entry := range rank(local) {
		target, ok := parse(entry.key)
		if !ok {
			continue
		}
		if entry.record.Score <= MinScore {
			last = append(last, target)
		} else {
			preferred = append(preferred, target)
		}
	}
	others := map[string]*Record{}
	for name, n := range b.networks {
		if name == networkName {
			continue
		}
		for key, record := range n.Records {
			if record.Score <= 0 || local[key] != nil {
				continue
			}
			if current := others[key]; current == nil || record.Score > current.Score {
				others[key] = record
			}
		}
	}
	for _, entry := range rank(others) {
		if target, ok := parse(entry.key); ok {
			preferred = append(preferred, target)
		}
	}
	return preferred, last
}

func (b *Book) prune(now time.Time) {
	stale := func(record rating.Record) bool {
		last := record.LastSuccess
		if record.LastFailure.After(last) {
			last = record.LastFailure
		}
		return now.Sub(last) > Lifetime
	}
	for name, n := range b.networks {
		if now.Sub(n.LastSeen) > Lifetime {
			delete(b.networks, name)
			continue
		}
		for key, record := range n.Records {
			if stale(record.Record) {
				delete(n.Records, key)
			}
		}
		for key, record := range n.Methods {
			if stale(*record) {
				delete(n.Methods, key)
			}
		}
		for key, w := range n.Walks {
			if now.Sub(w.LastUsed) > Lifetime {
				delete(n.Walks, key)
			}
		}
		for key, record := range n.Blocks {
			if record.Score == 0 || stale(*record) {
				delete(n.Blocks, key)
			}
		}
		if len(n.Blocks) > maxBlocksPerNetwork {
			keys := make([]netip.Prefix, 0, len(n.Blocks))
			for key := range n.Blocks {
				keys = append(keys, key)
			}
			abs := func(score rating.Score) int { return max(int(score), -int(score)) }
			slices.SortFunc(keys, func(x, y netip.Prefix) int {
				return cmp.Compare(abs(n.Blocks[y].Score), abs(n.Blocks[x].Score))
			})
			for _, key := range keys[maxBlocksPerNetwork:] {
				delete(n.Blocks, key)
			}
		}
		if len(n.Records) <= maxRecordsPerNetwork {
			continue
		}
		list := rank(n.Records)
		for _, entry := range list[maxRecordsPerNetwork:] {
			delete(n.Records, entry.key)
		}
	}
}

func unixOf(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func timeOf(seconds int64) time.Time {
	if seconds == 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0)
}

func marshalCompact(networks map[string]*network) ([]byte, error) {
	nets := make([]rustffi.EdgescanWireNetwork, 0, len(networks))
	for name, n := range networks {
		wn := rustffi.EdgescanWireNetwork{
			Name:     name,
			LastSeen: unixOf(n.LastSeen),
		}
		for k, r := range n.Records {
			wn.Records = append(wn.Records, rustffi.EdgescanWireRecord{
				Key:         k,
				Score:       int32(r.Score),
				LastSuccess: unixOf(r.LastSuccess),
				LastFailure: unixOf(r.LastFailure),
				RTTMs:       r.RTT.Milliseconds(),
			})
		}
		for k, m := range n.Methods {
			wn.Methods = append(wn.Methods, rustffi.EdgescanWireRating{
				Key:         k,
				Score:       int32(m.Score),
				LastSuccess: unixOf(m.LastSuccess),
				LastFailure: unixOf(m.LastFailure),
			})
		}
		for k, blk := range n.Blocks {
			wn.Blocks = append(wn.Blocks, rustffi.EdgescanWireRating{
				Key:         k.String(),
				Score:       int32(blk.Score),
				LastSuccess: unixOf(blk.LastSuccess),
				LastFailure: unixOf(blk.LastFailure),
			})
		}
		for k, wk := range n.Walks {
			wn.Walks = append(wn.Walks, rustffi.EdgescanWireWalk{
				Key:      k,
				Seed:     wk.Seed,
				Next:     wk.Next,
				LastUsed: unixOf(wk.LastUsed),
			})
		}
		nets = append(nets, wn)
	}
	return rustffi.EdgescanMarshalCompact(nets)
}

func unmarshalCompact(content []byte) (map[string]*network, error) {
	wnets, ok := rustffi.EdgescanUnmarshalCompact(content)
	if !ok {
		return nil, errNotCompact
	}
	networks := make(map[string]*network, len(wnets))
	for _, wn := range wnets {
		n := &network{
			LastSeen: timeOf(wn.LastSeen),
			Records:  make(map[string]*Record, len(wn.Records)),
			Methods:  make(map[string]*rating.Record, len(wn.Methods)),
			Blocks:   make(map[netip.Prefix]*rating.Record, len(wn.Blocks)),
			Walks:    make(map[string]*walk, len(wn.Walks)),
		}
		for _, r := range wn.Records {
			if _, err := ParseTarget(r.Key); err != nil {
				continue
			}
			n.Records[r.Key] = &Record{
				Record: rating.Record{
					Score:       rating.Score(r.Score),
					LastSuccess: timeOf(r.LastSuccess),
					LastFailure: timeOf(r.LastFailure),
				},
				RTT: time.Duration(r.RTTMs) * time.Millisecond,
			}
		}
		for _, m := range wn.Methods {
			n.Methods[m.Key] = &rating.Record{
				Score:       rating.Score(m.Score),
				LastSuccess: timeOf(m.LastSuccess),
				LastFailure: timeOf(m.LastFailure),
			}
		}
		for _, blk := range wn.Blocks {
			if p, err := netip.ParsePrefix(blk.Key); err == nil {
				n.Blocks[p] = &rating.Record{
					Score:       rating.Score(blk.Score),
					LastSuccess: timeOf(blk.LastSuccess),
					LastFailure: timeOf(blk.LastFailure),
				}
			}
		}
		for _, wk := range wn.Walks {
			n.Walks[wk.Key] = &walk{
				Seed:     wk.Seed,
				Next:     wk.Next,
				LastUsed: timeOf(wk.LastUsed),
			}
		}
		networks[wn.Name] = n
	}
	return networks, nil
}

func (b *Book) MarshalJSON() ([]byte, error) {
	b.access.Lock()
	defer b.access.Unlock()
	b.prune(time.Now())
	return marshalCompact(b.networks)
}

func (b *Book) UnmarshalJSON(content []byte) error {
	networks, err := unmarshalCompact(content)
	if err == errNotCompact {
		networks, err = unmarshalLegacy(content)
	}
	if err != nil {
		return err
	}
	b.access.Lock()
	b.networks = networks
	b.access.Unlock()
	return nil
}

func unmarshalLegacy(content []byte) (map[string]*network, error) {
	networks := make(map[string]*network)
	if err := json.Unmarshal(content, &networks); err != nil {
		return nil, err
	}
	for name, n := range networks {
		if n == nil {
			delete(networks, name)
			continue
		}
		if n.Records == nil {
			n.Records = make(map[string]*Record)
		}
		for key, record := range n.Records {
			if _, err := ParseTarget(key); err != nil || record == nil || record.LastSuccess.IsZero() {
				delete(n.Records, key)
			}
		}
		n.Walks = make(map[string]*walk)
		n.Blocks = make(map[netip.Prefix]*rating.Record)
		if n.Methods == nil {
			n.Methods = make(map[string]*rating.Record)
		}
		if n.LegacyNoise != "" {
			key := NoiseMethod(n.LegacyNoise)
			if n.Methods[key] == nil {
				n.Methods[key] = &rating.Record{Score: legacyNoiseScore, LastSuccess: n.LastSeen}
			}
			n.LegacyNoise = ""
		}
	}
	return networks, nil
}
