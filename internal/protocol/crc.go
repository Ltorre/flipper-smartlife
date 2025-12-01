package protocol

import (
	"hash/crc32"
)

// CalculateCRC32Tuya calculates CRC32 for Tuya protocol
func CalculateCRC32Tuya(data []byte) uint32 {
	// Tuya uses standard CRC32 with MPEG-2 polynomial
	return crc32.ChecksumIEEE(data)
}

// ValidateCRC32Tuya validates CRC32 checksum
func ValidateCRC32Tuya(data []byte, expectedCRC uint32) bool {
	calculated := CalculateCRC32Tuya(data)
	return calculated == expectedCRC
}
