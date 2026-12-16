package session

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// Real wire bytes transcribed from capture/bulk_events.txt
// (WN-G300TVGR, 192.0.2.199, official SX Virtual Link 5.2.1
// client + recgvmvpfz, 2026-12-17; analysis in
// capture/BULK_FINDINGS.md). The device sat at dev-001/014/0, so
// the device-address byte in these frames is 14 (0x0e). These are
// test fixtures, not generated data.

const (
	// Bulk IN request, seq 1214, EP 0x81, length 32768.
	bulkInReq1214 = "000304be00010e8102018200000000008000"
	// Its response header; the data is the 32,768-byte TS block
	// whose first packet is tsPacket188 below.
	bulkInResp1214Hdr = "000304be000000008000"
	// Bulk OUT request header, seq 15, EP 0x02, length 65536,
	// and the first 32 bytes of its firmware data ("MB8AC018").
	bulkOutReq15Hdr   = "8003000f00010e0202018200000000010000"
	bulkOutReq15Data  = "4d4238414330313800000000000000a00038000000000009000388206f520dbe"
	bulkOutReq18Hdr   = "8003001200010e0202018200000000008a40" // seq 18, last chunk, 35392 bytes
	bulkOutResp15     = "8003000f000000000000"                 // data-less ack
	intReq21          = "0002001500010e8302018040000100000040" // interrupt submit, seq 21, EP 0x83, len 64
	intResp21         = "00020015000000000003200000"           // 3-byte interrupt packet
	intReq23          = "0002001700010e8302018040000100000040"
	intResp23         = "00020017000000000006100003000380" // 6-byte interrupt packet
	intCancel1252     = "400204e400010e8302018040000100000000"
	bulkInReq5239     = "0003147700010e8102018200000000008000"
	bulkCancel5239    = "4003147700010e8102018200000000000000"
	ctrlOutReq13      = "8001000d00010e000201000840bc09000074000000020004"
	ctrlOutResp13     = "8001000d000000000000"
	tsPacket188       = "4705811bf663dbb1ae0736f6df307fff4e6b048d87c45fd456a5783aaabb1ae6fffd29dbf6c69865e6d4a64ccd655cf54998b29cc33ade609c5b5878a7d81d8c746202bd31517a60ccb96fb9029af0f190903199ed32c23c30e2e476f69241120fb5d86e7dac72f7f51eed55896124c4f6990f13aaeca9a86d9d20629e23cb46193ae160b8cf611cc94ed48be46b7a49f7af66158d6d83b50fef39bba70f1bab4d9e831cfc5b9a44dd3ff4310c950cb2ae6ea63b0bc1a1ef163c186c"
	bulkTestDeviceAdr = 14 // dev-001/014/0
)

// TestXferFramingMatchesCapture pins the bulk/interrupt request
// builders and the response parser against the captured bytes in
// both directions.
func TestXferFramingMatchesCapture(t *testing.T) {
	// Bulk IN request.
	got, err := BuildBulkInRequest(1214, bulkTestDeviceAdr, 0x81, 32768)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(bulkInReq1214); !bytes.Equal(got, want) {
		t.Fatalf("bulk IN request differs from capture:\n got % x\nwant % x", got, want)
	}
	got, err = BuildBulkInRequest(5239, bulkTestDeviceAdr, 0x81, 32768)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(bulkInReq5239); !bytes.Equal(got, want) {
		t.Fatalf("bulk IN request (seq 5239) differs:\n got % x\nwant % x", got, want)
	}

	// Interrupt IN requests.
	for seq, wantHex := range map[uint16]string{21: intReq21, 23: intReq23} {
		got, err := BuildInterruptInRequest(seq, bulkTestDeviceAdr, 0x83, 64)
		if err != nil {
			t.Fatal(err)
		}
		if want := mustHex(wantHex); !bytes.Equal(got, want) {
			t.Fatalf("interrupt request seq %d differs:\n got % x\nwant % x", seq, got, want)
		}
	}

	// Cancels: same header as the target, type | 0x4000, len 0.
	got, err = BuildCancelRequest(1252, TypeInterruptIn, bulkTestDeviceAdr, 0x83)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(intCancel1252); !bytes.Equal(got, want) {
		t.Fatalf("interrupt cancel differs:\n got % x\nwant % x", got, want)
	}
	got, err = BuildCancelRequest(5239, TypeBulkIn, bulkTestDeviceAdr, 0x81)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(bulkCancel5239); !bytes.Equal(got, want) {
		t.Fatalf("bulk cancel differs:\n got % x\nwant % x", got, want)
	}

	// Bulk OUT requests: header byte-identical, data appended.
	fwChunk := make([]byte, MaxBulkChunk)
	copy(fwChunk, mustHex(bulkOutReq15Data))
	got, err = BuildBulkOutRequest(15, bulkTestDeviceAdr, 0x02, fwChunk)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(bulkOutReq15Hdr); !bytes.Equal(got[:XferHeaderLen], want) {
		t.Fatalf("bulk OUT header differs:\n got % x\nwant % x", got[:XferHeaderLen], want)
	}
	if len(got) != XferHeaderLen+MaxBulkChunk {
		t.Fatalf("bulk OUT frame is %d bytes, want %d", len(got), XferHeaderLen+MaxBulkChunk)
	}
	got, err = BuildBulkOutRequest(18, bulkTestDeviceAdr, 0x02, make([]byte, 35392))
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(bulkOutReq18Hdr); !bytes.Equal(got[:XferHeaderLen], want) {
		t.Fatalf("bulk OUT last-chunk header differs:\n got % x\nwant % x", got[:XferHeaderLen], want)
	}

	// Parse the captured requests back.
	req, err := ParseXferRequest(mustHex(intReq21))
	if err != nil {
		t.Fatal(err)
	}
	if req.Type != TypeInterruptIn || req.Seq != 21 || req.Endpoint != 0x83 || req.Length != 64 || req.Cancel() {
		t.Fatalf("parsed interrupt request: %+v", req)
	}
	req, err = ParseXferRequest(mustHex(intCancel1252))
	if err != nil {
		t.Fatal(err)
	}
	if !req.Cancel() || req.Seq != 1252 || req.Length != 0 {
		t.Fatalf("parsed interrupt cancel: %+v", req)
	}
	outFrame, err := BuildBulkOutRequest(15, bulkTestDeviceAdr, 0x02, fwChunk)
	if err != nil {
		t.Fatal(err)
	}
	req, err = ParseXferRequest(outFrame)
	if err != nil {
		t.Fatal(err)
	}
	if req.Type != TypeBulkOut || req.Length != MaxBulkChunk || !bytes.Equal(req.Data, fwChunk) {
		t.Fatalf("parsed bulk OUT request: type %#x len %d data %d bytes",
			req.Type, req.Length, len(req.Data))
	}

	// Responses: interrupt packets, the bulk OUT ack, and the
	// bulk IN TS block (header + first captured TS packet,
	// zero-padded to the full 32,768 bytes).
	for _, fx := range []struct {
		hex  string
		typ  uint16
		seq  uint16
		data string
	}{
		{intResp21, TypeInterruptIn, 21, "200000"},
		{intResp23, TypeInterruptIn, 23, "100003000380"},
		{bulkOutResp15, TypeBulkOut, 15, ""},
		{ctrlOutResp13, TypeControlOut, 13, ""},
	} {
		resp, err := ParseResponse(mustHex(fx.hex))
		if err != nil {
			t.Fatal(err)
		}
		if resp.Type != fx.typ || resp.Seq != fx.seq || !bytes.Equal(resp.Data, mustHex(fx.data)) {
			t.Fatalf("response %s: got type %#x seq %d data % x", fx.hex, resp.Type, resp.Seq, resp.Data)
		}
		if built := BuildResponse(fx.typ, fx.seq, resp.Data); !bytes.Equal(built, mustHex(fx.hex)) {
			t.Fatalf("BuildResponse differs from capture for %s", fx.hex)
		}
	}

	pkt := mustHex(tsPacket188)
	if len(pkt) != 188 || pkt[0] != 0x47 {
		t.Fatalf("TS packet fixture: %d bytes, first %#x", len(pkt), pkt[0])
	}
	block := make([]byte, 32768)
	copy(block, pkt)
	respFrame := append(mustHex(bulkInResp1214Hdr), block...)
	resp, err := ParseResponse(respFrame)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Type != TypeBulkIn || resp.Seq != 1214 || len(resp.Data) != 32768 ||
		!bytes.Equal(resp.Data[:188], pkt) {
		t.Fatalf("bulk IN response: type %#x seq %d data %d bytes",
			resp.Type, resp.Seq, len(resp.Data))
	}
	if pid := binary.BigEndian.Uint16(resp.Data[1:3]) & 0x1fff; pid != 1409 {
		t.Fatalf("first TS packet PID = %d, want 1409", pid)
	}
}

// TestControlOutMatchesCapture pins the control OUT frame
// (22-byte header + data stage) against capture seq 13.
func TestControlOutMatchesCapture(t *testing.T) {
	setup := Setup{RequestType: 0x40, Request: 0xbc, Value: 0x0900, Index: 0x0074, Length: 2}
	frame := buildControlRequest(13, TypeControlOut, setup, bulkTestDeviceAdr)
	frame = append(frame, mustHex("0004")...)
	if want := mustHex(ctrlOutReq13); !bytes.Equal(frame, want) {
		t.Fatalf("control OUT request differs from capture:\n got % x\nwant % x", frame, want)
	}
}

// readRequestFrame reads one request frame from the fake-server
// side, following the framing rules of each transfer type.
func readRequestFrame(conn net.Conn) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	typ := binary.BigEndian.Uint16(head)
	var rest int
	var extra func(frame []byte) int
	switch typ {
	case TypeControl, TypeControlOut:
		rest = RequestLen - 2
		extra = func(frame []byte) int {
			if typ == TypeControlOut {
				return int(binary.BigEndian.Uint16(frame[offLength : offLength+2]))
			}
			return 0
		}
	case TypeInterruptIn, TypeBulkIn, TypeBulkOut,
		TypeInterruptIn | CancelBit, TypeBulkIn | CancelBit:
		rest = XferHeaderLen - 2
		extra = func(frame []byte) int {
			if typ == TypeBulkOut {
				return int(binary.BigEndian.Uint32(frame[offXferLen : offXferLen+4]))
			}
			return 0
		}
	default:
		return nil, &mismatchError{got: head, want: []byte("known type")}
	}
	frame := append(head, make([]byte, rest)...)
	if _, err := io.ReadFull(conn, frame[2:]); err != nil {
		return nil, err
	}
	if n := extra(frame); n > 0 {
		data := make([]byte, n)
		if _, err := io.ReadFull(conn, data); err != nil {
			return nil, err
		}
		frame = append(frame, data...)
	}
	return frame, nil
}

// TestTransfersAgainstFakeServer drives a Conn through a control
// OUT transfer, a chunked bulk write, a bulk IN read of one TS
// block and an interrupt read, against a fake server that speaks
// the captured framing and checks the client's sequence numbers.
func TestTransfersAgainstFakeServer(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	tsBlock := make([]byte, 32768)
	copy(tsBlock, mustHex(tsPacket188))
	payload := make([]byte, 100000) // bulk OUT: 65536 + 34464
	for i := range payload {
		payload[i] = byte(i * 7)
	}

	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		var nextSeq uint16
		var received []byte
		for step := 0; step < 6; step++ {
			frame, err := readRequestFrame(conn)
			if err != nil {
				serverErr <- err
				return
			}
			typ := binary.BigEndian.Uint16(frame[0:2])
			seq := binary.BigEndian.Uint16(frame[2:4])
			if typ&CancelBit != 0 {
				// The cancel must reproduce the captured bulk
				// cancel for seq 5239 byte-for-byte.
				if want := mustHex(bulkCancel5239); !bytes.Equal(frame, want) {
					serverErr <- &mismatchError{got: frame, want: want}
					return
				}
				continue
			}
			if seq != nextSeq {
				serverErr <- &mismatchError{
					got:  []byte{byte(seq >> 8), byte(seq)},
					want: []byte{byte(nextSeq >> 8), byte(nextSeq)},
				}
				return
			}
			nextSeq++
			var resp []byte
			switch typ {
			case TypeControlOut:
				resp = BuildResponse(typ, seq, nil)
			case TypeBulkOut:
				req, err := ParseXferRequest(frame)
				if err != nil {
					serverErr <- err
					return
				}
				received = append(received, req.Data...)
				resp = BuildResponse(typ, seq, nil)
			case TypeBulkIn:
				resp = BuildResponse(typ, seq, tsBlock)
			case TypeInterruptIn:
				resp = BuildResponse(typ, seq, []byte{0x20, 0x00, 0x00})
			default:
				serverErr <- &mismatchError{got: frame[:2], want: []byte("known type")}
				return
			}
			if _, err := conn.Write(resp); err != nil {
				serverErr <- err
				return
			}
		}
		if !bytes.Equal(received, payload) {
			serverErr <- &mismatchError{
				got:  received[:16],
				want: payload[:16],
			}
			return
		}
		serverErr <- nil
	}()

	done := make(chan error, 1)
	go func() {
		conn, err := Dial(ln.Addr().String(), 5*time.Second)
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeviceAddress(bulkTestDeviceAdr)

		// Control OUT (the seq-13 vendor command's shape).
		if _, err := conn.ControlOut(
			Setup{RequestType: 0x40, Request: 0xbc, Value: 0x0900, Index: 0x0074, Length: 2},
			[]byte{0x00, 0x04}); err != nil {
			done <- err
			return
		}
		// Bulk write of 100,000 bytes: two chunks, two acks.
		if err := conn.BulkWrite(0x02, payload); err != nil {
			done <- err
			return
		}
		// Bulk IN: one 32,768-byte TS block.
		data, err := conn.BulkRead(0x81, 32768)
		if err != nil {
			done <- err
			return
		}
		if !bytes.Equal(data, tsBlock) {
			done <- &mismatchError{got: data[:16], want: tsBlock[:16]}
			return
		}
		// Interrupt IN: the device's short packet.
		data, err = conn.InterruptRead(0x83, 64)
		if err != nil {
			done <- err
			return
		}
		if !bytes.Equal(data, []byte{0x20, 0x00, 0x00}) {
			done <- &mismatchError{got: data, want: []byte{0x20, 0x00, 0x00}}
			return
		}
		// Cancel of the (already answered) bulk read seq 5239:
		// the frame must equal the captured cancel byte-for-byte.
		if err := conn.Cancel(TypeBulkIn, 5239, 0x81); err != nil {
			done <- err
			return
		}
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("transfer replay timed out")
	}
}
