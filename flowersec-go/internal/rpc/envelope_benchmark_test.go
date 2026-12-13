package rpc

import (
	"bytes"
	"strconv"
	"testing"
)

func BenchmarkDecodeEnvelopePayload(bench *testing.B) {
	for _, size := range []int{1 << 10, 1 << 20, 8 << 20} {
		bench.Run(strconv.Itoa(size), func(bench *testing.B) {
			frame := append([]byte(`{"type_id":1,"request_id":7,"response_to":0,"payload":{"data":"`), bytes.Repeat([]byte("a"), size)...)
			frame = append(frame, `"}}`...)
			bench.ReportAllocs()
			bench.SetBytes(int64(len(frame)))
			for bench.Loop() {
				if _, err := decodeEnvelope(frame); err != nil {
					bench.Fatal(err)
				}
			}
		})
	}
}
