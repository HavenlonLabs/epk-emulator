package main

/*
#cgo CFLAGS: -std=c11
#include <stdlib.h>
#include "epk.h"
*/
import "C"

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"unsafe"

	"epk-codec-check/internal/adapter/epk/protocol"
)

func feed(device *C.struct_epk_device, rx *C.struct_epk_rx, request, response []byte) int {
	return int(C.epk_receive_device(device, rx, (*C.uint8_t)(&request[0]), C.size_t(len(request)), 0, (*C.uint8_t)(&response[0])))
}

func exchange(device *C.struct_epk_device, rx *C.struct_epk_rx, requests [][]byte, expectedReports int) (protocol.Frame, []byte) {
	const maxReports = (protocol.MaxMessageSize + protocol.PayloadSize - 1) / protocol.PayloadSize
	response := make([]byte, maxReports*protocol.FrameSize)
	for i, request := range requests {
		expectedCount := 0
		if i == len(requests)-1 {
			expectedCount = expectedReports
		}
		count := feed(device, rx, request, response)
		assert(count == expectedCount, "report count after request fragment %d: got %d, want %d", i, count, expectedCount)
	}

	var first protocol.Frame
	var message []byte
	var reassembly protocol.Reassembler
	for i := 0; i < expectedReports; i++ {
		start := i * protocol.FrameSize
		frame, err := protocol.ParseFrame(response[start : start+protocol.FrameSize])
		check(err)
		if i == 0 {
			first = frame
		}
		message, err = reassembly.Push(frame)
		check(err)
		assert((message != nil) == (i == expectedReports-1), "unexpected reassembly result at fragment %d", i)
	}
	return first, message
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func assert(ok bool, format string, args ...any) {
	if !ok {
		log.Fatalf(format, args...)
	}
}

func main() {
	directory, err := os.MkdirTemp(".", "state-")
	check(err)
	defer os.RemoveAll(directory)
	path := C.CString(directory)
	device := C.epk_device_open(path, false)
	C.free(unsafe.Pointer(path))
	assert(device != nil, "failed to open test device")
	defer C.epk_device_close(device)

	var rx C.struct_epk_rx
	pingData := []byte("hdc-s2b")
	requests, err := protocol.NewPingRequest(1, pingData)
	check(err)
	frame, message := exchange(device, &rx, requests, 1)
	check(protocol.MatchPong(frame, message, 1, pingData))
	fmt.Println("PASS HDC handshake PING/PONG")

	infoRequest, err := protocol.NewGetInfoRequest(2)
	check(err)
	frame, message = exchange(device, &rx, [][]byte{infoRequest}, 2)
	info, err := protocol.ParseGetInfo(frame, message, 2)
	check(err)
	assert(info.Serial == C.GoString(C.epk_device_get_serial(device)) && info.FirmwareVersion == C.EPK_FIRMWARE_VERSION &&
		info.DeviceName == C.EPK_TEST_NAME && !info.FactoryMode, "unexpected info: %+v", info)
	fmt.Println("PASS GET_INFO across 2 reports")

	pinRequest, err := protocol.NewPinIsSetRequest(3)
	check(err)
	frame, message = exchange(device, &rx, [][]byte{pinRequest}, 1)
	pinSet, err := protocol.ParsePinIsSet(frame, message, 3)
	check(err)
	assert(!pinSet, "PIN state changed")
	fmt.Println("PASS PIN_IS_SET=false")

	badRequest := make([]byte, protocol.FrameSize)
	check(protocol.BuildFrame(protocol.Frame{
		MsgType: protocol.MsgPinSetReq, Seq: 4, Flags: protocol.FlagStart | protocol.FlagEnd, FragCount: 1,
	}, badRequest))
	frame, message = exchange(device, &rx, [][]byte{badRequest}, 1)
	protocolError, err := protocol.ParseErrorResp(message)
	check(err)
	assert(frame.MsgType == protocol.MsgPinSetResp && frame.Seq == 4 &&
		frame.Flags&protocol.FlagError != 0 && protocolError.Code == C.EPK_ERR_PARAM &&
		protocolError.ReqMsg == protocol.MsgPinSetReq, "unexpected malformed PIN_SET reply: %+v", protocolError)
	fmt.Println("PASS malformed PIN_SET rejected")

	const unknownCommand = 0xFE
	check(protocol.BuildFrame(protocol.Frame{
		MsgType: unknownCommand, Seq: 6, Flags: protocol.FlagStart | protocol.FlagEnd, FragCount: 1,
	}, badRequest))
	frame, message = exchange(device, &rx, [][]byte{badRequest}, 1)
	protocolError, err = protocol.ParseErrorResp(message)
	check(err)
	assert(frame.MsgType == C.EPK_ERROR_RESP && frame.Seq == 6 &&
		frame.Flags&protocol.FlagError != 0 && protocolError.Code == protocol.ErrCodeUnsupportedCmd &&
		protocolError.ReqMsg == unknownCommand, "unexpected unknown command reply: %+v", protocolError)
	fmt.Println("PASS unsupported command error envelope")

	data := bytes.Repeat([]byte{0x5A}, protocol.MaxMessageSize-protocol.TLVHeaderSize)
	requests, err = protocol.NewPingRequest(5, data)
	check(err)
	assert(len(requests) == 20, "max-size PING encoded to %d fragments", len(requests))
	frame, message = exchange(device, &rx, requests, 20)
	check(protocol.MatchPong(frame, message, 5, data))
	fmt.Println("PASS max-size PING/PONG with 20 reports each way")

	response := make([]byte, protocol.FrameSize)
	assert(feed(device, &rx, requests[0], response) == 0, "first PING fragment unexpectedly completed")
	badCRC := bytes.Clone(requests[1])
	badCRC[63] ^= 1
	assert(feed(device, &rx, badCRC, response) == -1, "invalid CRC accepted")
	assert(feed(device, &rx, requests[1], response) == -1, "continued an invalidated sequence")
	frame, message = exchange(device, &rx, [][]byte{pinRequest}, 1)
	pinSet, err = protocol.ParsePinIsSet(frame, message, 3)
	check(err)
	assert(!pinSet, "PIN state changed after rejected requests")
	fmt.Println("PASS CRC rejection, reassembly reset and state recovery")
}
