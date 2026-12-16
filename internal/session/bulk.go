package session

// Bulk and interrupt transfer framing, confirmed by the recording
// capture of 2026-12-17 (capture/bulk.pcapng, analysis in
// capture/BULK_FINDINGS.md): a GV-DTX051 driven over SX Virtual
// Link by the official client + recgvmvpfz, 5,278 requests and
// 5,067 responses, all accounted for.
//
// Bulk/interrupt requests use an 18-byte header (not the control
// transfer's 22 bytes):
//
//	+0x00 u16be type (base 2 interrupt / 3 bulk, 0x8000 = OUT,
//	      0x4000 = cancel)
//	+0x02 u16be sequence number (the counter shared with control)
//	+0x04 u16be 1 (request flag)
//	+0x06 u16be {device address, endpoint address}
//	+0x08 u16be 0x0201 (constant, UNINTERPRETED)
//	+0x0a u16be bulk 0x8200 / interrupt 0x8040 (values confirmed,
//	      meaning UNINTERPRETED — see BULK_FINDINGS.md §8)
//	+0x0c u16be bulk 0 / interrupt 1 (values confirmed, meaning
//	      UNINTERPRETED)
//	+0x0e u32be transfer length: for OUT, the number of data
//	      bytes following the header; for IN, the requested
//	      length; for cancels, 0
//
// A bulk OUT request is the header plus its data; the server
// answers with a data-less response only after receiving all of
// it, and the captured client waits for that ack before sending
// the next chunk (chunks of at most 65,536 bytes). An IN request
// is the header alone; the response carries the actual transfer
// data (bulk IN: exactly the requested 32,768 bytes in all 336
// samples — one continuous TS stream cut into blocks; interrupt:
// the device's short packet, 3 or 6 bytes against a 64-byte
// request). A cancel reuses its target's sequence number and
// header with the type OR'd with 0x4000 and the length zeroed;
// the server never responds to a cancel itself.

import (
	"encoding/binary"
	"fmt"
)

const (
	// TypeInterruptIn is an interrupt IN transfer (request).
	TypeInterruptIn = 0x0002
	// TypeBulkIn is a bulk IN transfer (request).
	TypeBulkIn = 0x0003
	// TypeBulkOut is a bulk OUT transfer (request + data).
	TypeBulkOut = 0x8003

	// CancelBit OR'd into a bulk/interrupt request type turns
	// the frame into a cancel of the request with the same
	// sequence number.
	CancelBit = 0x4000

	// XferHeaderLen is the bulk/interrupt request header length.
	XferHeaderLen = 18

	// MaxBulkChunk is the largest data chunk the captured client
	// puts in one bulk OUT request (65,536 bytes); Conn.BulkWrite
	// splits at the same size.
	MaxBulkChunk = 65536

	// bulkWordA and interruptWordA are the +0x0a header words;
	// bulkParam and interruptParam are the +0x0c words. All four
	// values are confirmed by the capture; their meaning is
	// uninterpreted (capture/BULK_FINDINGS.md §8).
	bulkWordA      = 0x8200
	interruptWordA = 0x8040
	bulkParam      = 0
	interruptParam = 1

	offXferLen = 0x0e // u32be transfer length inside an xfer header
)

// xferWords returns the +0x0a/+0x0c header words for a base
// transfer type (2 or 3, direction/cancel bits ignored).
func xferWords(baseType uint16) (wordA, param uint16, err error) {
	switch baseType & 0x00ff {
	case TypeInterruptIn:
		return interruptWordA, interruptParam, nil
	case TypeBulkIn:
		return bulkWordA, bulkParam, nil
	}
	return 0, 0, fmt.Errorf("session: no xfer header words for type %#04x", baseType)
}

// buildXferHeader builds the 18-byte bulk/interrupt request (or
// cancel) header. For cancels the caller passes the type with
// CancelBit set and length 0.
func buildXferHeader(seq, typ uint16, devAddr, endpoint uint8, length uint32) ([]byte, error) {
	wordA, param, err := xferWords(typ)
	if err != nil {
		return nil, err
	}
	frame := make([]byte, XferHeaderLen)
	binary.BigEndian.PutUint16(frame[0:2], typ)
	binary.BigEndian.PutUint16(frame[2:4], seq)
	binary.BigEndian.PutUint16(frame[4:6], 1) // request flag
	binary.BigEndian.PutUint16(frame[6:8], word6(devAddr, endpoint))
	binary.BigEndian.PutUint16(frame[8:10], reqWord8)
	binary.BigEndian.PutUint16(frame[10:12], wordA)
	binary.BigEndian.PutUint16(frame[12:14], param)
	binary.BigEndian.PutUint32(frame[offXferLen:offXferLen+4], length)
	return frame, nil
}

// BuildBulkOutRequest builds a bulk OUT request frame: the
// 18-byte header plus data, byte-identical to the captured
// client's firmware-upload frames for the same parameters.
func BuildBulkOutRequest(seq uint16, devAddr, endpoint uint8, data []byte) ([]byte, error) {
	frame, err := buildXferHeader(seq, TypeBulkOut, devAddr, endpoint, uint32(len(data)))
	if err != nil {
		return nil, err
	}
	return append(frame, data...), nil
}

// BuildBulkInRequest builds a bulk IN request frame (header
// only) asking for length bytes from endpoint.
func BuildBulkInRequest(seq uint16, devAddr, endpoint uint8, length uint32) ([]byte, error) {
	return buildXferHeader(seq, TypeBulkIn, devAddr, endpoint, length)
}

// BuildInterruptInRequest builds an interrupt IN request frame
// (header only) asking for up to length bytes from endpoint.
func BuildInterruptInRequest(seq uint16, devAddr, endpoint uint8, length uint32) ([]byte, error) {
	return buildXferHeader(seq, TypeInterruptIn, devAddr, endpoint, length)
}

// BuildCancelRequest builds the cancel frame for the request
// with the given sequence number and base type (TypeBulkIn or
// TypeInterruptIn): the target's header with CancelBit set and
// the length zeroed, byte-identical to the captured cancels.
func BuildCancelRequest(seq, baseType uint16, devAddr, endpoint uint8) ([]byte, error) {
	return buildXferHeader(seq, baseType|CancelBit, devAddr, endpoint, 0)
}

// XferRequest is one parsed bulk/interrupt request (or cancel)
// frame.
type XferRequest struct {
	Type     uint16 // +0x00, including direction/cancel bits
	Seq      uint16 // +0x02
	Endpoint uint8  // low byte of +0x06
	Length   uint32 // +0x0e transfer length
	Data     []byte // OUT payload after the header (bulk OUT only)
	Raw      []byte // full frame as received
}

// Cancel reports whether the frame is a cancel (type & 0x4000).
func (r *XferRequest) Cancel() bool { return r.Type&CancelBit != 0 }

// ParseXferRequest parses a bulk/interrupt request frame. For a
// bulk OUT frame the data after the header is included and its
// length must match the header's transfer length.
func ParseXferRequest(frame []byte) (*XferRequest, error) {
	if len(frame) < XferHeaderLen {
		return nil, fmt.Errorf("%w: need %d bytes, got %d", ErrShortFrame, XferHeaderLen, len(frame))
	}
	typ := binary.BigEndian.Uint16(frame[0:2])
	if _, _, err := xferWords(typ); err != nil {
		return nil, err
	}
	req := &XferRequest{
		Type:     typ,
		Seq:      binary.BigEndian.Uint16(frame[2:4]),
		Endpoint: frame[7],
		Length:   binary.BigEndian.Uint32(frame[offXferLen : offXferLen+4]),
		Raw:      append([]byte(nil), frame...),
	}
	if typ == TypeBulkOut {
		data := frame[XferHeaderLen:]
		if uint32(len(data)) != req.Length {
			return nil, fmt.Errorf("%w: header promises %d data bytes, frame has %d",
				ErrShortFrame, req.Length, len(data))
		}
		req.Data = append([]byte(nil), data...)
	}
	return req, nil
}

// BulkWrite sends data to a bulk OUT endpoint, split into chunks
// of at most MaxBulkChunk bytes exactly as the captured client
// splits its firmware upload; each chunk is acknowledged by a
// data-less response before the next is sent.
func (c *Conn) BulkWrite(endpoint uint8, data []byte) error {
	for len(data) > 0 {
		chunk := data
		if len(chunk) > MaxBulkChunk {
			chunk = chunk[:MaxBulkChunk]
		}
		data = data[len(chunk):]
		seq := c.nextSeq()
		frame, err := BuildBulkOutRequest(seq, c.devAddr, endpoint, chunk)
		if err != nil {
			return err
		}
		if _, err := c.conn.Write(frame); err != nil {
			return fmt.Errorf("session: write bulk OUT request: %w", err)
		}
		if _, err := c.readResponse(TypeBulkOut, seq); err != nil {
			return err
		}
	}
	return nil
}

// BulkRead issues one bulk IN request for length bytes from
// endpoint and returns the response data. In the capture the
// server always returns exactly the requested length (32,768);
// a shorter return is passed through, not treated as an error.
func (c *Conn) BulkRead(endpoint uint8, length uint32) ([]byte, error) {
	return c.xferIn(TypeBulkIn, endpoint, length)
}

// InterruptRead issues one interrupt IN request for up to length
// bytes from endpoint and returns the response data, which is
// the device's actual (usually much shorter) interrupt packet.
// Unlike the captured client — which keeps an interrupt read
// outstanding and cancels it after ~40 ms — this waits for the
// response; use Conn.Cancel from another goroutine to abandon a
// pending read (the Conn is still not safe for concurrent use:
// the cancel races the read's response matching by design of the
// protocol, and a late response will surface as an error in the
// pending read).
func (c *Conn) InterruptRead(endpoint uint8, length uint32) ([]byte, error) {
	return c.xferIn(TypeInterruptIn, endpoint, length)
}

// xferIn is the shared submit-and-wait of BulkRead/InterruptRead.
func (c *Conn) xferIn(typ uint16, endpoint uint8, length uint32) ([]byte, error) {
	seq := c.nextSeq()
	frame, err := buildXferHeader(seq, typ, c.devAddr, endpoint, length)
	if err != nil {
		return nil, err
	}
	if _, err := c.conn.Write(frame); err != nil {
		return nil, fmt.Errorf("session: write IN request: %w", err)
	}
	resp, err := c.readResponse(typ, seq)
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// Cancel sends a cancel frame for the outstanding request with
// the given sequence number and base type (TypeBulkIn or
// TypeInterruptIn) on endpoint. No sequence number is consumed
// and no response is expected: the server silently drops the
// pending transfer (a response already on its way may still
// arrive). In the capture the official client cancels every
// interrupt read 0–40 ms after submitting it and cancels the
// one pending bulk read when recording stops.
func (c *Conn) Cancel(baseType, seq uint16, endpoint uint8) error {
	frame, err := BuildCancelRequest(seq, baseType, c.devAddr, endpoint)
	if err != nil {
		return err
	}
	if _, err := c.conn.Write(frame); err != nil {
		return fmt.Errorf("session: write cancel: %w", err)
	}
	return nil
}
