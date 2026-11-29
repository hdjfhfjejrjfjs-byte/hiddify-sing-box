package tf

import "github.com/sagernet/sing-box/hiddify/rustffi"

const recordLayerHeaderLen int = 5

type MyServerName struct {
	Index                     int
	Length                    int
	ServerName                string
	ExtensionsListLengthIndex int
}

func IndexTLSServerName(payload []byte) *MyServerName {
	idx, length, extIdx, sni, ok := rustffi.TLSFragmentIndexSNI(payload)
	if !ok {
		return nil
	}
	return &MyServerName{
		Index:                     idx,
		Length:                    length,
		ServerName:                sni,
		ExtensionsListLengthIndex: extIdx,
	}
}
