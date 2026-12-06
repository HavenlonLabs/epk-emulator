package main

/*
#cgo CFLAGS: -std=c11
#include <stdlib.h>
#include "epk.h"
*/
import "C"

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"time"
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
	checkKeyGates(func(requests [][]byte, count int) (protocol.Frame, []byte) {
		return exchange(device, &rx, requests, count)
	}, true)
	if transport := os.Getenv("EPK_FIRMWARE_TRANSPORT"); transport != "" {
		checkFirmwareKeyGates(transport)
	}

}

// The HDC codec has no SIG_MSG command yet. Use its normal frame/TLV encoding.
func keyFrames(kind, seq uint8, tlvs ...protocol.TLV) [][]byte {
	payload, err := protocol.EncodeTLVs(tlvs)
	check(err)
	var reports [][]byte
	count := (len(payload) + protocol.PayloadSize - 1) / protocol.PayloadSize
	for i := 0; i < count; i++ {
		start := i * protocol.PayloadSize
		end := min(start+protocol.PayloadSize, len(payload))
		frame := protocol.Frame{
			MsgType: kind, Seq: seq, FragIndex: uint8(i), FragCount: uint8(count),
			Payload: payload[start:end], TotalLen: uint16(len(payload)),
		}
		if i == 0 {
			frame.Flags |= protocol.FlagStart
		}
		if i+1 == count {
			frame.Flags |= protocol.FlagEnd
		}
		report := make([]byte, protocol.FrameSize)
		check(protocol.BuildFrame(frame, report))
		reports = append(reports, report)
	}
	return reports
}

type keyExchange func([][]byte, int) (protocol.Frame, []byte)

func checkKeyGates(send keyExchange, expectRealPoint bool) {
	const signReq, signResp, digestTLV, signatureTLV = 0x0b, 0x0c, 0x41, 0x42
	const pinNotSet, pinLocked, badParam = 0x0c, 0x0b, 0x07
	read, err := protocol.NewReadPublicKeyRequest(20)
	check(err)
	slot := protocol.TLV{Type: protocol.TLVKeySlot, Value: []byte{0, 0}}
	digest := protocol.TLV{Type: digestTLV, Value: bytes.Repeat([]byte("aB"), 32)}
	sign := keyFrames(signReq, 21, slot, digest)

	assertError := func(req [][]byte, code byte) {
		sent, err := protocol.ParseFrame(req[0])
		check(err)
		reply, msg := send(req, 1)
		assert(reply.MsgType == C.EPK_ERROR_RESP && reply.Seq == sent.Seq &&
			reply.Flags == protocol.FlagStart|protocol.FlagEnd|protocol.FlagError|protocol.FlagIsResponse,
			"wrong error envelope for request 0x%02x", sent.MsgType)
		assert(bytes.Equal(msg, []byte{0xf0, 1, 0, code, 0xf1, 1, 0, sent.MsgType}),
			"wrong safe error TLVs for request 0x%02x", sent.MsgType)
	}
	assertError(read, pinNotSet)
	assertError(sign, pinLocked)
	assertError(keyFrames(protocol.MsgReadKeyReq, 22,
		protocol.TLV{Type: protocol.TLVKeySlot, Value: []byte{1, 0}}), badParam)
	assertError(keyFrames(protocol.MsgReadKeyReq, 23, slot, slot), badParam)
	assertError(keyFrames(signReq, 24, slot,
		protocol.TLV{Type: digestTLV, Value: digest.Value[:63]}), badParam)
	badDigest := bytes.Clone(digest.Value)
	badDigest[0] = 'z'
	assertError(keyFrames(signReq, 25, slot, protocol.TLV{Type: digestTLV, Value: badDigest}), badParam)

	req, err := protocol.NewPinGetSaltIterRequest(26)
	check(err)
	frame, msg := send([][]byte{req}, 1)
	salt, iter, err := protocol.ParsePinGetSaltIter(frame, msg, 26)
	check(err)
	derived := bytes.Repeat([]byte{0x11}, 32)
	set, err := protocol.NewPinSetRequest(27, salt, iter, derived)
	check(err)
	frame, msg = send(set, 1)
	check(protocol.ParsePinSetResponse(frame, msg, 27))
	assertError(read, pinLocked)
	assertError(sign, pinLocked)

	verify, err := protocol.NewPinVerifyRequest(28, salt, iter, derived)
	check(err)
	frame, msg = send(verify, 1)
	outcome, err := protocol.ParsePinVerifyResponse(frame, msg, 28)
	check(err)
	assert(outcome.VerifyErr == 0, "test PIN did not unlock the device")

	frame, msg = send(read, 2)
	if expectRealPoint {
		_, err = protocol.ParseReadPublicKeyResponse(frame, msg, 20)
		check(err)
	}
	assert(frame.MsgType == protocol.MsgReadKeyResp && len(msg) == 67 &&
		bytes.Equal(msg[:3], []byte{protocol.TLVPublicKey, 64, 0}), "invalid 64-byte public key TLV")
	frame, msg = send(sign, 2)
	assert(frame.MsgType == signResp && len(msg) == 67 &&
		bytes.Equal(msg[:3], []byte{signatureTLV, 64, 0}), "invalid 64-byte signature TLV")

	wrong, err := protocol.NewPinVerifyRequest(29, salt, iter, bytes.Repeat([]byte{0x22}, 32))
	check(err)
	frame, msg = send(wrong, 1)
	outcome, err = protocol.ParsePinVerifyResponse(frame, msg, 29)
	check(err)
	assert(outcome.VerifyErr == 3, "expected wrong PIN result")
	assertError(read, pinLocked)
	assertError(sign, pinLocked)
}

func checkFirmwareKeyGates(transport string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, transport, "unset")
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	check(err)
	output, err := cmd.StdoutPipe()
	check(err)
	check(cmd.Start())
	checkKeyGates(func(requests [][]byte, count int) (protocol.Frame, []byte) {
		for _, report := range requests {
			_, err := input.Write(report)
			check(err)
		}
		var first protocol.Frame
		var merged []byte
		var reassembler protocol.Reassembler
		for i := 0; i < count; i++ {
			report := make([]byte, protocol.FrameSize+1)
			_, err := io.ReadFull(output, report)
			check(err)
			assert(report[0] == 0, "unexpected firmware report ID")
			frame, err := protocol.ParseFrame(report[1:])
			check(err)
			if i == 0 {
				first = frame
			}
			merged, err = reassembler.Push(frame)
			check(err)
			assert((merged != nil) == (i+1 == count), "firmware response finished at wrong fragment")
		}
		return first, merged
	}, false)
	check(input.Close())
	extra, err := io.ReadAll(output)
	check(err)
	check(cmd.Wait())
	assert(len(extra) == 0, "unexpected firmware response reports")
	fmt.Println("PASS same HDC READ_KEY/SIG_MSG inputs, PIN gates, response fragments and errors on firmware and Emulator")
}
