package geosite

import (
	"bufio"
	"io"
	"os"
	"sync"

	"github.com/sagernet/sing-box/hiddify/rustffi"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/varbin"
)

type Reader struct {
	access         sync.Mutex
	reader         io.ReadSeeker
	bufferedReader *bufio.Reader
	metadataIndex  int64
	domainIndex    map[string]int
	domainLength   map[string]int
}

func Open(path string) (*Reader, []string, error) {
	content, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	reader, codes, err := NewReader(content)
	if err != nil {
		content.Close()
		return nil, nil, err
	}
	return reader, codes, nil
}

func NewReader(readSeeker io.ReadSeeker) (*Reader, []string, error) {
	reader := &Reader{
		reader:         readSeeker,
		bufferedReader: bufio.NewReader(readSeeker),
	}
	metaOff, entries, err := rustffi.GeositeReadMetadata(reader.bufferedReader)
	if err != nil {
		return nil, nil, err
	}
	domainIndex := make(map[string]int, len(entries))
	domainLength := make(map[string]int, len(entries))
	codes := make([]string, 0, len(entries))
	for _, e := range entries {
		domainIndex[e.Code] = e.Index
		domainLength[e.Code] = e.Length
		codes = append(codes, e.Code)
	}
	reader.metadataIndex = metaOff
	reader.domainIndex = domainIndex
	reader.domainLength = domainLength
	return reader, codes, nil
}

func (r *Reader) Read(code string) ([]Item, error) {
	r.access.Lock()
	defer r.access.Unlock()

	index, exists := r.domainIndex[code]
	if !exists {
		return nil, E.New("code ", code, " not exists!")
	}
	if _, err := r.reader.Seek(r.metadataIndex+int64(index), io.SeekStart); err != nil {
		return nil, err
	}
	r.bufferedReader.Reset(r.reader)
	rawItems, err := rustffi.GeositeReadItems(r.bufferedReader, r.domainLength[code])
	if err != nil {
		return nil, err
	}
	if len(rawItems) == 0 {
		return nil, nil
	}
	items := make([]Item, len(rawItems))
	for i, ri := range rawItems {
		items[i] = Item{
			Type:  ItemType(ri.Type),
			Value: ri.Value,
		}
	}
	return items, nil
}

func (r *Reader) Upstream() any {
	return r.reader
}

func Write(writer varbin.Writer, domains map[string][]Item) error {
	rawMap := make(map[string][]rustffi.GeositeRawItem, len(domains))
	for code, items := range domains {
		rawItems := make([]rustffi.GeositeRawItem, len(items))
		for i, it := range items {
			rawItems[i] = rustffi.GeositeRawItem{
				Type:  uint8(it.Type),
				Value: it.Value,
			}
		}
		rawMap[code] = rawItems
	}
	encoded := rustffi.GeositeWriteAll(rawMap)
	_, err := writer.Write(encoded)
	return err
}

func writeString(writer varbin.Writer, value string) error {
	_, err := writer.Write(rustffi.GeositeWriteString(value))
	return err
}

type byteReaderAdapter struct {
	br io.ByteReader
}

func (a byteReaderAdapter) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b, err := a.br.ReadByte()
	if err != nil {
		return 0, err
	}
	p[0] = b
	return 1, nil
}

func readString(reader io.ByteReader) (string, error) {
	if r, ok := reader.(io.Reader); ok {
		return rustffi.GeositeReadString(r)
	}
	return rustffi.GeositeReadString(byteReaderAdapter{br: reader})
}
