package session

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"
	"unicode/utf16"
)

// Real wire bytes transcribed from capture/connect_events.txt
// [12]-[24] (WN-G300TVGR, 192.0.2.199, official SX Virtual Link
// 5.2.1 client, 2026-12-16). See capture/CONNECT_FINDINGS.md §6.
// These are test fixtures, not generated data.

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// exchange is one captured control-transfer round trip.
type exchange struct {
	setup    Setup
	request  string // hex, 22 bytes
	response string // hex, 10-byte header + data
	data     string // hex, expected response data
}

// The six GET_DESCRIPTOR exchanges of the captured enumeration.
var enumerationExchanges = []exchange{
	{ // device descriptor, 18 bytes
		setup:    Setup{RequestType: 0x80, Request: 0x06, Value: 0x0100, Index: 0, Length: 18},
		request:  "00010000000105000201000880060100000000000012",
		response: "000100000000000000121201000200000040bb043d05000101020001",
		data:     "1201000200000040bb043d05000101020001",
	},
	{ // configuration descriptor, first 9 bytes
		setup:    Setup{RequestType: 0x80, Request: 0x06, Value: 0x0200, Index: 0, Length: 9},
		request:  "00010001000105000201000880060200000000000009",
		response: "0001000100000000000909022e0001010080fa",
		data:     "09022e0001010080fa",
	},
	{ // configuration descriptor, full 46 bytes
		setup:   Setup{RequestType: 0x80, Request: 0x06, Value: 0x0200, Index: 0, Length: 46},
		request: "0001000200010500020100088006020000000000002e",
		response: "0001000200000000002e09022e0001010080fa0904000004ffffff0007058102" +
			"000200070502020002000705830340000107058402000200",
		data: "09022e0001010080fa0904000004ffffff000705810200020007050202000200" +
			"0705830340000107058402000200",
	},
	{ // string descriptor 0 (LANGID)
		setup:    Setup{RequestType: 0x80, Request: 0x06, Value: 0x0300, Index: 0, Length: 255},
		request:  "000100030001050002010008800603000000000000ff",
		response: "0001000300000000000404030904",
		data:     "04030904",
	},
	{ // string descriptor 1, LANGID 0x0409
		setup:   Setup{RequestType: 0x80, Request: 0x06, Value: 0x0301, Index: 0x0409, Length: 255},
		request: "000100040001050002010008800603010409000000ff",
		response: "0001000400000000002c2c0349002d004f002000440041005400410020004400" +
			"450056004900430045002c00200049004e0043002e00",
		data: "2c0349002d004f00200044004100540041002000440045005600490043004500" +
			"2c00200049004e0043002e00",
	},
	{ // string descriptor 2, LANGID 0x0409
		setup:   Setup{RequestType: 0x80, Request: 0x06, Value: 0x0302, Index: 0x0409, Length: 255},
		request: "000100050001050002010008800603020409000000ff",
		response: "00010005000000000026260349002d004f002000440041005400410020004700" +
			"56002d00440054005800300035003100",
		data: "260349002d004f00200044004100540041002000470056002d00440054005800" +
			"300035003100",
	},
}

// TestControlFramingMatchesCapture pins the framing in both
// directions against the captured bytes: building a request from
// the semantic setup packet reproduces the official client's frame
// exactly, and parsing a captured response yields its data.
func TestControlFramingMatchesCapture(t *testing.T) {
	for i, ex := range enumerationExchanges {
		seq := uint16(i)

		got := BuildControlRequest(seq, ex.setup)
		if want := mustHex(ex.request); !bytes.Equal(got, want) {
			t.Fatalf("exchange %d: request differs from capture:\n got % x\nwant % x", i, got, want)
		}

		gotSeq, gotSetup, err := ParseControlRequest(got)
		if err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
		if gotSeq != seq || gotSetup != ex.setup {
			t.Fatalf("exchange %d: parsed seq %d setup %+v, want %d %+v",
				i, gotSeq, gotSetup, seq, ex.setup)
		}

		resp, err := ParseControlResponse(mustHex(ex.response))
		if err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
		if resp.Seq != seq {
			t.Fatalf("exchange %d: response seq %d, want %d", i, resp.Seq, seq)
		}
		if want := mustHex(ex.data); !bytes.Equal(resp.Data, want) {
			t.Fatalf("exchange %d: response data differs:\n got % x\nwant % x", i, resp.Data, want)
		}

		if built := BuildControlResponse(seq, resp.Data); !bytes.Equal(built, mustHex(ex.response)) {
			t.Fatalf("exchange %d: BuildControlResponse differs from capture", i)
		}
	}

	if _, err := ParseControlResponse(mustHex(enumerationExchanges[0].response)[:8]); err == nil {
		t.Fatal("expected error for short response")
	}
	if _, _, err := ParseControlRequest(mustHex(enumerationExchanges[0].request)[:10]); err == nil {
		t.Fatal("expected error for short request")
	}
}

// decodeUTF16String decodes a USB string descriptor's text.
func decodeUTF16String(t *testing.T, data []byte) string {
	t.Helper()
	if len(data) < 2 || int(data[0]) != len(data) || data[1] != 0x03 {
		t.Fatalf("not a string descriptor: % x", data)
	}
	u16 := make([]uint16, 0, (len(data)-2)/2)
	for i := 2; i+1 < len(data); i += 2 {
		u16 = append(u16, binary.LittleEndian.Uint16(data[i:i+2]))
	}
	return string(utf16.Decode(u16))
}

// TestEnumerationAgainstFakeServer replays the captured enumeration
// over a real TCP connection: a fake server checks every request
// byte-for-byte against the capture and answers with the captured
// responses; the client walks the same GET_DESCRIPTOR sequence the
// official client did.
func TestEnumerationAgainstFakeServer(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		for _, ex := range enumerationExchanges {
			req := make([]byte, RequestLen)
			if _, err := io.ReadFull(conn, req); err != nil {
				serverErr <- err
				return
			}
			if want := mustHex(ex.request); !bytes.Equal(req, want) {
				serverErr <- &mismatchError{got: req, want: want}
				return
			}
			if _, err := conn.Write(mustHex(ex.response)); err != nil {
				serverErr <- err
				return
			}
		}
		serverErr <- nil
	}()

	type result struct {
		datas [][]byte
		err   error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := Dial(ln.Addr().String(), 5*time.Second)
		if err != nil {
			done <- result{err: err}
			return
		}
		defer conn.Close()
		var datas [][]byte
		steps := []struct {
			descType, index uint8
			langID, length  uint16
		}{
			{1, 0, 0, 18},       // device
			{2, 0, 0, 9},        // config, head
			{2, 0, 0, 46},       // config, full
			{3, 0, 0, 255},      // string 0 (LANGID)
			{3, 1, 0x0409, 255}, // string 1
			{3, 2, 0x0409, 255}, // string 2
		}
		for _, st := range steps {
			data, err := conn.GetDescriptor(st.descType, st.index, st.langID, st.length)
			if err != nil {
				done <- result{err: err}
				return
			}
			datas = append(datas, data)
		}
		done <- result{datas: datas}
	}()

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatal(res.err)
		}
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
		if len(res.datas) != len(enumerationExchanges) {
			t.Fatalf("got %d responses, want %d", len(res.datas), len(enumerationExchanges))
		}
		for i, ex := range enumerationExchanges {
			if want := mustHex(ex.data); !bytes.Equal(res.datas[i], want) {
				t.Fatalf("exchange %d: data differs:\n got % x\nwant % x", i, res.datas[i], want)
			}
		}
		// The device descriptor is the GV-DTX051's, in genuine USB
		// byte order.
		dev := res.datas[0]
		if vid := binary.LittleEndian.Uint16(dev[8:10]); vid != 0x04bb {
			t.Fatalf("VID = %04x, want 04bb", vid)
		}
		if pid := binary.LittleEndian.Uint16(dev[10:12]); pid != 0x053d {
			t.Fatalf("PID = %04x, want 053d", pid)
		}
		if s := decodeUTF16String(t, res.datas[4]); s != "I-O DATA DEVICE, INC." {
			t.Fatalf("string 1 = %q", s)
		}
		if s := decodeUTF16String(t, res.datas[5]); s != "I-O DATA GV-DTX051" {
			t.Fatalf("string 2 = %q", s)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("enumeration replay timed out")
	}
}

type mismatchError struct{ got, want []byte }

func (e *mismatchError) Error() string {
	return "request differs from capture:\n got " + hex.EncodeToString(e.got) +
		"\nwant " + hex.EncodeToString(e.want)
}
