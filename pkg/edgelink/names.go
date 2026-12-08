package edgelink

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const AliasPrefix = "galactic-edge:hostattach:"
const PodTableBase = 0x10000000
const PodTableSpan = 0x01000000

func Handle(uid string) (string, uint32) {
	sum := sha256.Sum256([]byte(uid))
	number := binary.BigEndian.Uint64(sum[:8])
	var handle [5]byte
	for index := range handle {
		handle[index] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[number%62]
		number /= 62
	}
	return string(handle[:]), PodTableBase + binary.BigEndian.Uint32(sum[8:12])%PodTableSpan
}

func HostName(vpc, uid string) string {
	handle, _ := Handle(uid)
	return fmt.Sprintf("E%09s%s", vpc, handle)
}
