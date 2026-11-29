package rustffi

/*
#include "hiddify_rs.h"
*/
import "C"

const (
	SniffKindTLS        = 0
	SniffKindHTTP       = 1
	SniffKindDNS        = 2
	SniffKindStreamDNS  = 3
	SniffKindDTLS       = 4
	SniffKindSSH        = 5
	SniffKindRDP        = 6
	SniffKindSTUN       = 7
	SniffKindNTP        = 8
	SniffKindBitTorrent = 9
	SniffKindUTP        = 10
	SniffKindUDPTracker = 11
	SniffKindQUIC       = 12
)

const (
	SniffStatusOK           = 0
	SniffStatusNeedMoreData = 1
	SniffStatusInvalid      = 2
)

type SniffResult struct {
	Status   int
	Protocol string
	Domain   string
	Client   string
	Context  []byte
	Error    string
}

func SniffRun(kind int, data, prevCtx []byte) SniffResult {
	dPtr, dLen := slicePtr(data)
	cPtr, cLen := slicePtr(prevCtx)
	var cRes C.CSniffResult
	C.hiddify_sniff_run(C.int32_t(kind), dPtr, dLen, cPtr, cLen, &cRes)
	res := SniffResult{
		Status:   int(cRes.status),
		Protocol: takeString(cRes.protocol),
		Domain:   takeString(cRes.domain),
		Client:   takeString(cRes.client),
		Context:  takeBytes(cRes.context),
		Error:    takeString(cRes.error),
	}
	return res
}
