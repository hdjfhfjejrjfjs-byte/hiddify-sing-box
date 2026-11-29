package rustffi

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"unsafe"
)

type KcpParsedSeg struct {
	Kind     uint8 // 1 = Data, 2 = Ack, 3 = Cmd
	Conv     uint16
	Cmd      uint8
	Option   uint8
	U32A     uint32
	U32B     uint32
	U32C     uint32
	Consumed int
	Payload  []byte
	Numbers  []uint32
}

func KcpParseSegment(buf []byte) (*KcpParsedSeg, bool) {
	if len(buf) < 4 {
		return nil, false
	}
	ptr, n := slicePtr(buf)
	var cSeg C.CKcpParsedSegment
	rc := C.hiddify_kcp_parse_segment(ptr, n, &cSeg)
	if rc != 0 {
		return nil, false
	}
	res := &KcpParsedSeg{
		Kind:     uint8(cSeg.kind),
		Conv:     uint16(cSeg.conv),
		Cmd:      uint8(cSeg.cmd),
		Option:   uint8(cSeg.option),
		U32A:     uint32(cSeg.u32_a),
		U32B:     uint32(cSeg.u32_b),
		U32C:     uint32(cSeg.u32_c),
		Consumed: int(cSeg.consumed),
	}
	switch res.Kind {
	case 1:
		res.Payload = takeBytes(cSeg.payload)
	case 2:
		raw := takeBytes(cSeg.payload)
		if len(raw) >= 4 {
			cnt := len(raw) / 4
			res.Numbers = make([]uint32, cnt)
			for i := range cnt {
				res.Numbers[i] = binary.NativeEndian.Uint32(raw[i*4 : (i+1)*4])
			}
		}
	default:
		C.hiddify_rs_buf_free(cSeg.payload)
	}
	return res, true
}

func KcpSerializeData(dst []byte, conv uint16, option uint8, timestamp, number, sendingNext uint32, payload []byte) {
	pPtr, pLen := slicePtr(payload)
	C.hiddify_kcp_serialize_data(
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
		C.uint16_t(conv),
		C.uint8_t(option),
		C.uint32_t(timestamp),
		C.uint32_t(number),
		C.uint32_t(sendingNext),
		pPtr, pLen,
	)
}

func KcpSerializeAck(dst []byte, conv uint16, option uint8, recvWin, recvNext, timestamp uint32, numbers []uint32) {
	var nPtr *C.uint32_t
	if len(numbers) > 0 {
		nPtr = (*C.uint32_t)(unsafe.Pointer(&numbers[0]))
	}
	C.hiddify_kcp_serialize_ack(
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
		C.uint16_t(conv),
		C.uint8_t(option),
		C.uint32_t(recvWin),
		C.uint32_t(recvNext),
		C.uint32_t(timestamp),
		nPtr,
		C.size_t(len(numbers)),
	)
}

func KcpSerializeCmd(dst []byte, conv uint16, cmd, option uint8, sendingNext, receivingNext, peerRTO uint32) {
	C.hiddify_kcp_serialize_cmd(
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
		C.uint16_t(conv),
		C.uint8_t(cmd),
		C.uint8_t(option),
		C.uint32_t(sendingNext),
		C.uint32_t(receivingNext),
		C.uint32_t(peerRTO),
	)
}

func KcpSendNew(sendingInFlight, sendingBufSize, cwndMult uint32) uintptr {
	return uintptr(C.hiddify_kcp_send_new(C.uint32_t(sendingInFlight), C.uint32_t(sendingBufSize), C.uint32_t(cwndMult)))
}

func KcpSendFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_kcp_send_free(C.uintptr_t(handle))
	}
}

func KcpSendRelease(handle uintptr) {
	if handle != 0 {
		C.hiddify_kcp_send_release(C.uintptr_t(handle))
	}
}

func KcpSendPush(handle uintptr, payload []byte) bool {
	pPtr, pLen := slicePtr(payload)
	return C.hiddify_kcp_send_push(C.uintptr_t(handle), pPtr, pLen) != 0
}

func KcpSendProcessReceivingNext(handle uintptr, nextNum uint32) {
	C.hiddify_kcp_send_process_receiving_next(C.uintptr_t(handle), C.uint32_t(nextNum))
}

func KcpSendProcessAck(handle uintptr, current, recvWin, recvNext, timestamp uint32, numbers []uint32, rto uint32) (rtt uint32, hasRTT bool) {
	var nPtr *C.uint32_t
	if len(numbers) > 0 {
		nPtr = (*C.uint32_t)(unsafe.Pointer(&numbers[0]))
	}
	var cHas C.uint8_t
	var cRTT C.uint32_t
	C.hiddify_kcp_send_process_ack(
		C.uintptr_t(handle),
		C.uint32_t(current),
		C.uint32_t(recvWin),
		C.uint32_t(recvNext),
		C.uint32_t(timestamp),
		nPtr,
		C.size_t(len(numbers)),
		C.uint32_t(rto),
		&cHas,
		&cRTT,
	)
	return uint32(cRTT), cHas != 0
}

func KcpSendFlush(handle uintptr, current, rto uint32, conv uint16, option uint8) (segments [][]byte, pingNeeded bool) {
	var outSegs C.HiddifyBuf
	var cPing C.uint8_t
	C.hiddify_kcp_send_flush(
		C.uintptr_t(handle),
		C.uint32_t(current),
		C.uint32_t(rto),
		C.uint16_t(conv),
		C.uint8_t(option),
		&outSegs,
		&cPing,
	)
	return unpackByteSlices(takeBytes(outSegs)), cPing != 0
}

func KcpSendCloseWrite(handle uintptr) {
	C.hiddify_kcp_send_close_write(C.uintptr_t(handle))
}

func KcpSendIsEmpty(handle uintptr) bool {
	return C.hiddify_kcp_send_is_empty(C.uintptr_t(handle)) != 0
}

func KcpSendFirstUnacked(handle uintptr) uint32 {
	return uint32(C.hiddify_kcp_send_first_unacked(C.uintptr_t(handle)))
}

func KcpRecvNew(windowSize, mssPlusOverhead uint32) uintptr {
	return uintptr(C.hiddify_kcp_recv_new(C.uint32_t(windowSize), C.uint32_t(mssPlusOverhead)))
}

func KcpRecvFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_kcp_recv_free(C.uintptr_t(handle))
	}
}

func KcpRecvProcessSendingNext(handle uintptr, num uint32) {
	C.hiddify_kcp_recv_process_sending_next(C.uintptr_t(handle), C.uint32_t(num))
}

func KcpRecvProcessSegment(handle uintptr, number, timestamp, sendingNext uint32, payload []byte) {
	pPtr, pLen := slicePtr(payload)
	C.hiddify_kcp_recv_process_segment(
		C.uintptr_t(handle),
		C.uint32_t(number),
		C.uint32_t(timestamp),
		C.uint32_t(sendingNext),
		pPtr, pLen,
	)
}

func KcpRecvDrain(handle uintptr) [][]byte {
	var outChunks C.HiddifyBuf
	C.hiddify_kcp_recv_drain(C.uintptr_t(handle), &outChunks)
	return unpackByteSlices(takeBytes(outChunks))
}

func KcpRecvIsDataAvailable(handle uintptr) bool {
	return C.hiddify_kcp_recv_is_data_available(C.uintptr_t(handle)) != 0
}

func KcpRecvNextNumber(handle uintptr) uint32 {
	return uint32(C.hiddify_kcp_recv_next_number(C.uintptr_t(handle)))
}

func KcpRecvUpdateNecessary(handle uintptr) bool {
	return C.hiddify_kcp_recv_update_necessary(C.uintptr_t(handle)) != 0
}

func KcpRecvFlushAcks(handle uintptr, current, rto uint32, conv uint16, option uint8) [][]byte {
	var outSegs C.HiddifyBuf
	C.hiddify_kcp_recv_flush_acks(
		C.uintptr_t(handle),
		C.uint32_t(current),
		C.uint32_t(rto),
		C.uint16_t(conv),
		C.uint8_t(option),
		&outSegs,
	)
	return unpackByteSlices(takeBytes(outSegs))
}
