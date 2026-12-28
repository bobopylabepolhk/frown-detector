package http2fp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/http"
	"testing"
)

func buildFrame(frameType, flags uint8, streamID uint32, payload []byte) []byte {
	var b bytes.Buffer
	l := len(payload)
	b.WriteByte(byte(l >> 16))
	b.WriteByte(byte(l >> 8))
	b.WriteByte(byte(l))
	b.WriteByte(frameType)
	b.WriteByte(flags)
	_ = binary.Write(&b, binary.BigEndian, streamID&0x7fffffff)
	b.Write(payload)
	return b.Bytes()
}

func buildSettingsPayload(params ...SettingParam) []byte {
	var b bytes.Buffer
	for _, p := range params {
		_ = binary.Write(&b, binary.BigEndian, p.ID)
		_ = binary.Write(&b, binary.BigEndian, p.Value)
	}
	return b.Bytes()
}

func buildWindowUpdatePayload(inc uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, inc)
	return b
}

func buildPriorityPayload(excl bool, dep uint32, weight uint8) []byte {
	b := make([]byte, 5)
	v := dep & 0x7fffffff
	if excl {
		v |= 0x80000000
	}
	binary.BigEndian.PutUint32(b[0:4], v)
	b[4] = weight
	return b
}

func TestAkamaiH2_ChromeVector(t *testing.T) {
	var stream bytes.Buffer
	stream.WriteString(ClientPreface)
	stream.Write(buildFrame(frameSettings, 0, 0, buildSettingsPayload(
		SettingParam{ID: 1, Value: 65536},
		SettingParam{ID: 2, Value: 0},
		SettingParam{ID: 4, Value: 6291456},
		SettingParam{ID: 6, Value: 262144},
	)))
	stream.Write(buildFrame(frameWindowUpdate, 0, 0, buildWindowUpdatePayload(15663105)))
	// Indexed pseudo-headers: :method(2), :authority(1), :scheme(7), :path(4)
	hpackBlock := []byte{0x82, 0x81, 0x87, 0x84}
	stream.Write(buildFrame(frameHeaders, flagEndHeaders, 1, hpackBlock))

	fp, err := ParsePrefaceAndFrames(stream.Bytes())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
	if fp.AkamaiString != want {
		t.Errorf("Akamai string mismatch:\n  got:  %s\n  want: %s", fp.AkamaiString, want)
	}
}

func TestAkamaiH2_PriorityAfterHeadersEarlyBreak(t *testing.T) {
	// If a client sends SETTINGS -> HEADERS (END_HEADERS) -> WINDOW_UPDATE -> PRIORITY,
	// the parser should still capture WINDOW_UPDATE and PRIORITY instead of breaking early.
	var stream bytes.Buffer
	stream.WriteString(ClientPreface)
	stream.Write(buildFrame(frameSettings, 0, 0, buildSettingsPayload(SettingParam{ID: 1, Value: 65536})))
	stream.Write(buildFrame(frameHeaders, flagEndHeaders, 1, []byte{0x82, 0x81, 0x87, 0x84}))
	stream.Write(buildFrame(frameWindowUpdate, 0, 0, buildWindowUpdatePayload(12517377)))
	stream.Write(buildFrame(framePriority, 0, 3, buildPriorityPayload(false, 0, 200)))

	fp, err := ParsePrefaceAndFrames(stream.Bytes())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !fp.HasWindowUpdate || fp.WindowUpdate != 12517377 {
		t.Errorf("BUG: early break dropped trailing WINDOW_UPDATE (got HasWindowUpdate=%v, WindowUpdate=%d, Akamai=%s)",
			fp.HasWindowUpdate, fp.WindowUpdate, fp.AkamaiString)
	}
	if len(fp.Priorities) != 1 {
		t.Errorf("BUG: early break dropped trailing PRIORITY frame (got %d priorities)", len(fp.Priorities))
	}
}

func TestConnectionSniffer_PartialFramesFreezeBug(t *testing.T) {
	var sniffer ConnectionSniffer

	// Chunk 1: preface + SETTINGS only
	var chunk1 bytes.Buffer
	chunk1.WriteString(ClientPreface)
	chunk1.Write(buildFrame(frameSettings, 0, 0, buildSettingsPayload(SettingParam{ID: 1, Value: 65536})))
	sniffer.Append(chunk1.Bytes())

	// Caller peeks fingerprint while only SETTINGS have arrived
	fp1, err := sniffer.Fingerprint()
	if err != nil {
		t.Fatalf("unexpected error on chunk1: %v", err)
	}
	if len(fp1.Settings) != 1 {
		t.Fatalf("expected 1 setting, got %d", len(fp1.Settings))
	}

	// Chunk 2: WINDOW_UPDATE + HEADERS arrive shortly after
	var chunk2 bytes.Buffer
	chunk2.Write(buildFrame(frameWindowUpdate, 0, 0, buildWindowUpdatePayload(15663105)))
	chunk2.Write(buildFrame(frameHeaders, flagEndHeaders, 1, []byte{0x82, 0x81, 0x87, 0x84}))
	sniffer.Append(chunk2.Bytes())

	fp2, err := sniffer.Fingerprint()
	if err != nil {
		t.Fatalf("unexpected error on chunk2: %v", err)
	}
	if !fp2.HasWindowUpdate || len(fp2.PseudoHeaderOrder) == 0 {
		t.Errorf("BUG: ConnectionSniffer froze after SETTINGS-only read; dropped WINDOW_UPDATE and HEADERS (got Akamai=%q)", fp2.AkamaiString)
	}
}

func TestParsePrefaceAndFrames_MalformedAndDoS(t *testing.T) {
	// Bad preface
	if _, err := ParsePrefaceAndFrames([]byte("GET / HTTP/1.1\r\n\r\nHost: a\r\n\r\n")); !errors.Is(err, ErrNotHTTP2) {
		t.Errorf("expected ErrNotHTTP2, got %v", err)
	}
	// Truncated preface
	if _, err := ParsePrefaceAndFrames([]byte(ClientPreface[:10])); !errors.Is(err, ErrTruncated) {
		t.Errorf("expected ErrTruncated, got %v", err)
	}
	// Huge frame length > MaxFramePayload
	huge := append([]byte(ClientPreface), 0xff, 0xff, 0xff, frameSettings, 0, 0, 0, 0, 0)
	if _, err := ParsePrefaceAndFrames(huge); !errors.Is(err, ErrMalformed) {
		t.Errorf("expected ErrMalformed for 16MB frame length, got %v", err)
	}
	// Non-multiple-of-6 SETTINGS payload
	badSettings := append([]byte(ClientPreface), buildFrame(frameSettings, 0, 0, []byte{0, 1, 2, 3, 4})...)
	if _, err := ParsePrefaceAndFrames(badSettings); !errors.Is(err, ErrMalformed) {
		t.Errorf("expected ErrMalformed for 5-byte SETTINGS payload, got %v", err)
	}
	// Short WINDOW_UPDATE
	badWU := append([]byte(ClientPreface), buildFrame(frameWindowUpdate, 0, 0, []byte{1, 2, 3})...)
	if _, err := ParsePrefaceAndFrames(badWU); !errors.Is(err, ErrMalformed) {
		t.Errorf("expected ErrMalformed for 3-byte WINDOW_UPDATE, got %v", err)
	}
	// Short PRIORITY
	badPrio := append([]byte(ClientPreface), buildFrame(framePriority, 0, 1, []byte{1, 2, 3, 4})...)
	if _, err := ParsePrefaceAndFrames(badPrio); !errors.Is(err, ErrMalformed) {
		t.Errorf("expected ErrMalformed for 4-byte PRIORITY, got %v", err)
	}
	// PADDED exceeding frame payload
	badPad := append([]byte(ClientPreface), buildFrame(frameHeaders, flagPadded|flagEndHeaders, 1, []byte{0x10, 0x82})...)
	if _, err := ParsePrefaceAndFrames(badPad); !errors.Is(err, ErrMalformed) {
		t.Errorf("expected ErrMalformed for padLen > payload, got %v", err)
	}
	// PADDED + PRIORITY boundary
	padPrio := append([]byte(ClientPreface), buildFrame(frameHeaders, flagPadded|flagPriority|flagEndHeaders, 1, []byte{0, 0, 0, 0, 0, 15, 0x82, 0x81, 0x87, 0x84})...)
	fp, err := ParsePrefaceAndFrames(padPrio)
	if err != nil {
		t.Fatalf("unexpected error for valid padded+priority HEADERS: %v", err)
	}
	if len(fp.PseudoHeaderOrder) != 4 {
		t.Errorf("expected 4 pseudo-headers, got %v", fp.PseudoHeaderOrder)
	}
	// Partial result preserved when trailing frame is truncated
	partial := append([]byte(ClientPreface), buildFrame(frameSettings, 0, 0, buildSettingsPayload(SettingParam{ID: 3, Value: 100}))...)
	partial = append(partial, 0x00, 0x00, 0x10, frameWindowUpdate, 0, 0, 0, 0, 0, 0x01) // truncated
	fpPart, err := ParsePrefaceAndFrames(partial)
	if !errors.Is(err, ErrTruncated) {
		t.Errorf("expected ErrTruncated on trailing frame, got %v", err)
	}
	if fpPart == nil || len(fpPart.Settings) != 1 || fpPart.Settings[0].ID != 3 {
		t.Errorf("expected preserved SETTINGS from before truncation, got %+v", fpPart)
	}

	// RFC 9113 §6.9: WINDOW_UPDATE with 0 increment is a protocol error
	zeroWU := append([]byte(ClientPreface), buildFrame(frameWindowUpdate, 0, 0, buildWindowUpdatePayload(0))...)
	if _, err := ParsePrefaceAndFrames(zeroWU); err == nil {
		t.Errorf("SPEC-GAP: WINDOW_UPDATE increment=0 was accepted without error (RFC 9113 §6.9)")
	}

	// RFC 9113 §6.5: SETTINGS ACK with non-empty payload is a FRAME_SIZE_ERROR
	badAck := append([]byte(ClientPreface), buildFrame(frameSettings, flagAck, 0, buildSettingsPayload(SettingParam{ID: 1, Value: 1}))...)
	if _, err := ParsePrefaceAndFrames(badAck); err == nil {
		t.Errorf("SPEC-GAP: SETTINGS ACK with non-zero payload was silently ignored (RFC 9113 §6.5)")
	}

	// Truncated HPACK varint & Huffman literal name safety (no panic)
	hpackEvil := [][]byte{
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		{0x40, 0x83, 0xaa, 0xbb, 0xcc, 0x82, 0x11, 0x22}, // huffman name + huffman value
		{0x40, 0x7f, 0xff, 0xff, 0xff, 0xff},             // huge literal length
		{0x00, 0x04, 'x', '-', 'a', 'b', 0x01, '1'},
		{0x20, 0xff, 0xff},                               // table size update truncated
	}
	for i, blk := range hpackEvil {
		raw := append([]byte(ClientPreface), buildFrame(frameHeaders, flagEndHeaders, 1, blk)...)
		_, _ = ParsePrefaceAndFrames(raw)
		_ = i
	}

	// Random fuzz loop: zero panics
	buf := make([]byte, 256)
	copy(buf, ClientPreface)
	for i := 0; i < 1000; i++ {
		_, _ = rand.Read(buf[len(ClientPreface):])
		_, _ = ParsePrefaceAndFrames(buf[:len(ClientPreface)+(i%200)])
	}
}

func TestJA4H_VectorsAndEdgeCases(t *testing.T) {
	req, _ := http.NewRequest("POST", "https://fd.client.ru/v1/collect", nil)
	req.ProtoMajor = 2
	req.ProtoMinor = 0
	req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en;q=0.8")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "b=2; a=1")
	req.Header.Set("Referer", "https://client.ru/")

	got := ComputeJA4H(req, []string{":method", ":path", "user-agent", "content-type", "accept-language", "cookie", "referer"})
	if len(got) != 12+1+12+1+12+1+12 {
		t.Fatalf("unexpected JA4H length %d: %s", len(got), got)
	}
	if got[:12] != "po20cr03ruru" {
		t.Errorf("expected JA4H partA po20cr03ruru, got %s", got[:12])
	}

	// Empty Cookie header should not falsely flip cookie flag? Document actual behavior.
	reqEmpty, _ := http.NewRequest("GET", "https://fd.client.ru/", nil)
	reqEmpty.ProtoMajor = 1
	reqEmpty.ProtoMinor = 1
	reqEmpty.Header.Add("Cookie", "")
	gotEmpty := ComputeJA4H(reqEmpty, nil)
	if gotEmpty[4] != 'n' {
		t.Logf("NOTE: empty Cookie header produced flag '%c' (%s)", gotEmpty[4], gotEmpty)
	}

	// Nil request safety
	if gotNil := ComputeJA4H(nil, nil); gotNil != "0000nn000000_000000000000_000000000000_000000000000" {
		t.Errorf("unexpected nil JA4H: %s", gotNil)
	}
}

func FuzzParsePrefaceAndFrames(f *testing.F) {
	valid := append([]byte(ClientPreface), buildFrame(frameSettings, 0, 0, buildSettingsPayload(SettingParam{ID: 1, Value: 65536}))...)
	valid = append(valid, buildFrame(frameWindowUpdate, 0, 0, buildWindowUpdatePayload(15663105))...)
	valid = append(valid, buildFrame(frameHeaders, flagEndHeaders, 1, []byte{0x82, 0x81, 0x87, 0x84})...)
	f.Add(valid)
	f.Add([]byte(ClientPreface))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParsePrefaceAndFrames(data)
	})
}
