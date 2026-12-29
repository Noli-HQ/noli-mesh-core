package main

import (
	"bytes"
	"encoding/json"
	"sync"
)

const (
	jsonOutInitCap    = 1024
	jsonOutMaxPoolCap = 64 << 10
)

var jsonOutPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, jsonOutInitCap))
	},
}

// encodeJSONPooled encodes value into a pooled buffer and returns the buffer
// alongside the JSON slice without json.Encoder's trailing newline (matching
// json.Marshal byte-for-byte). On success, the caller must return buf via
// putJSONBuffer once finished copying data.
func encodeJSONPooled(value any) (*bytes.Buffer, []byte, error) {
	buf := jsonOutPool.Get().(*bytes.Buffer)
	buf.Reset()
	if err := json.NewEncoder(buf).Encode(value); err != nil {
		putJSONBuffer(buf)
		return nil, nil, err
	}
	data := buf.Bytes()
	if n := len(data); n > 0 && data[n-1] == '\n' {
		data = data[:n-1]
	}
	return buf, data, nil
}

func shouldPoolJSONBuffer(buf *bytes.Buffer) bool {
	return buf != nil && buf.Cap() <= jsonOutMaxPoolCap
}

// putJSONBuffer performs best-effort zeroing of written bytes before returning
// buf to jsonOutPool when its capacity is within jsonOutMaxPoolCap.
func putJSONBuffer(buf *bytes.Buffer) {
	if buf == nil {
		return
	}
	clear(buf.Bytes())
	buf.Reset()
	if shouldPoolJSONBuffer(buf) {
		jsonOutPool.Put(buf)
	}
}
