package ja3

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/hiddify/rustffi"
	"golang.org/x/exp/slices"
)

const (
	GreaseBitmask uint16 = 0x0F0F

	LengthErr        string = "length check %v failed"
	ContentTypeErr   string = "content type not matching"
	VersionErr       string = "version check %v failed"
	HandshakeTypeErr string = "handshake type not matching"
	SNITypeErr       string = "SNI type not supported"
)

type ParseError struct {
	errType string
	check   int
}

func (e *ParseError) Error() string {
	if e.errType == LengthErr || e.errType == VersionErr {
		return fmt.Sprintf(e.errType, e.check)
	}
	return fmt.Sprint(e.errType)
}

func decodeParseError(msg string) error {
	if strings.HasPrefix(msg, "length check ") && strings.HasSuffix(msg, " failed") {
		numStr := strings.TrimSuffix(strings.TrimPrefix(msg, "length check "), " failed")
		n, _ := strconv.Atoi(numStr)
		return &ParseError{errType: LengthErr, check: n}
	}
	if strings.HasPrefix(msg, "version check ") && strings.HasSuffix(msg, " failed") {
		numStr := strings.TrimSuffix(strings.TrimPrefix(msg, "version check "), " failed")
		n, _ := strconv.Atoi(numStr)
		return &ParseError{errType: VersionErr, check: n}
	}
	return &ParseError{errType: msg}
}

type ClientHello struct {
	Version             uint16
	CipherSuites        []uint16
	Extensions          []uint16
	EllipticCurves      []uint16
	EllipticCurvePF     []uint8
	Versions            []uint16
	SignatureAlgorithms []uint16
	ServerName          string
	ja3ByteString       []byte
	ja3Hash             string
}

func (j *ClientHello) Equals(another *ClientHello, ignoreExtensionsSequence bool) bool {
	if j.Version != another.Version {
		return false
	}
	if !slices.Equal(j.CipherSuites, another.CipherSuites) {
		return false
	}
	if !ignoreExtensionsSequence && !slices.Equal(j.Extensions, another.Extensions) {
		return false
	}
	if ignoreExtensionsSequence && !slices.Equal(j.Extensions, another.sortedExtensions()) {
		return false
	}
	if !slices.Equal(j.EllipticCurves, another.EllipticCurves) {
		return false
	}
	if !slices.Equal(j.EllipticCurvePF, another.EllipticCurvePF) {
		return false
	}
	if !slices.Equal(j.SignatureAlgorithms, another.SignatureAlgorithms) {
		return false
	}
	return true
}

func (j *ClientHello) sortedExtensions() []uint16 {
	extensions := make([]uint16, len(j.Extensions))
	copy(extensions, j.Extensions)
	slices.Sort(extensions)
	return extensions
}

func Compute(payload []byte) (*ClientHello, error) {
	parsed, errMsg := rustffi.JA3Compute(payload)
	if errMsg != "" {
		return &ClientHello{}, decodeParseError(errMsg)
	}
	return &ClientHello{
		Version:             parsed.Version,
		CipherSuites:        parsed.CipherSuites,
		Extensions:          parsed.Extensions,
		EllipticCurves:      parsed.EllipticCurves,
		EllipticCurvePF:     parsed.EllipticCurvePF,
		Versions:            parsed.Versions,
		SignatureAlgorithms: parsed.SignatureAlgorithms,
		ServerName:          parsed.ServerName,
		ja3ByteString:       parsed.JA3Bytes,
		ja3Hash:             parsed.JA3Hash,
	}, nil
}

func (j *ClientHello) marshalJA3() {
	const (
		dashByte  = byte('-')
		commaByte = byte(',')
	)
	byteStringLen := 6*(1+len(j.CipherSuites)+len(j.Extensions)+len(j.EllipticCurves)) + 4*len(j.EllipticCurvePF) - 1
	if byteStringLen < 8 {
		byteStringLen = 8
	}
	byteString := make([]byte, 0, byteStringLen)
	byteString = strconv.AppendUint(byteString, uint64(j.Version), 10)
	byteString = append(byteString, commaByte)
	if len(j.CipherSuites) != 0 {
		for _, val := range j.CipherSuites {
			if val&GreaseBitmask != 0x0A0A {
				continue
			}
			byteString = strconv.AppendUint(byteString, uint64(val), 10)
			byteString = append(byteString, dashByte)
		}
		byteString[len(byteString)-1] = commaByte
	} else {
		byteString = append(byteString, commaByte)
	}
	if len(j.Extensions) != 0 {
		for _, val := range j.Extensions {
			if val&GreaseBitmask != 0x0A0A {
				continue
			}
			byteString = strconv.AppendUint(byteString, uint64(val), 10)
			byteString = append(byteString, dashByte)
		}
		byteString[len(byteString)-1] = commaByte
	} else {
		byteString = append(byteString, commaByte)
	}
	if len(j.EllipticCurves) != 0 {
		for _, val := range j.EllipticCurves {
			if val&GreaseBitmask != 0x0A0A {
				continue
			}
			byteString = strconv.AppendUint(byteString, uint64(val), 10)
			byteString = append(byteString, dashByte)
		}
		byteString[len(byteString)-1] = commaByte
	} else {
		byteString = append(byteString, commaByte)
	}
	if len(j.EllipticCurvePF) != 0 {
		for _, val := range j.EllipticCurvePF {
			byteString = strconv.AppendUint(byteString, uint64(val), 10)
			byteString = append(byteString, dashByte)
		}
		byteString = byteString[:len(byteString)-1]
	}
	j.ja3ByteString = byteString
}

func (j *ClientHello) String() string {
	if j.ja3ByteString == nil {
		j.marshalJA3()
	}
	return string(j.ja3ByteString)
}

func (j *ClientHello) Hash() string {
	if j.ja3ByteString == nil {
		j.marshalJA3()
	}
	if j.ja3Hash == "" {
		j.ja3Hash = rustffi.JA3MD5Hex(j.ja3ByteString)
	}
	return j.ja3Hash
}
