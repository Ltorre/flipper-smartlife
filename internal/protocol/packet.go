package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/davehops/smartlife-exploit/internal/config"
	"github.com/davehops/smartlife-exploit/internal/models"
)

// ParsePacketStructure parses a raw Tuya packet
func ParsePacketStructure(raw []byte) (models.TuyaPacket, error) {
	packet := models.TuyaPacket{
		Valid: false,
	}

	if len(raw) < 16 {
		return packet, fmt.Errorf("packet too short: %d bytes", len(raw))
	}

	// Parse header
	buf := bytes.NewReader(raw)

	if err := binary.Read(buf, binary.BigEndian, &packet.Magic); err != nil {
		return packet, fmt.Errorf("failed to read magic: %w", err)
	}

	if packet.Magic != config.TuyaMagicHeader {
		return packet, fmt.Errorf("invalid magic header: 0x%08X", packet.Magic)
	}

	if err := binary.Read(buf, binary.BigEndian, &packet.Sequence); err != nil {
		return packet, fmt.Errorf("failed to read sequence: %w", err)
	}

	if err := binary.Read(buf, binary.BigEndian, &packet.Command); err != nil {
		return packet, fmt.Errorf("failed to read command: %w", err)
	}

	var payloadLen uint32
	if err := binary.Read(buf, binary.BigEndian, &payloadLen); err != nil {
		return packet, fmt.Errorf("failed to read payload length: %w", err)
	}

	// Read payload
	if int(payloadLen) > len(raw)-16 {
		return packet, fmt.Errorf("invalid payload length: %d", payloadLen)
	}

	packet.Payload = make([]byte, payloadLen)
	if _, err := buf.Read(packet.Payload); err != nil {
		return packet, fmt.Errorf("failed to read payload: %w", err)
	}

	// Read CRC and suffix
	if len(raw) >= int(16+payloadLen+8) {
		if err := binary.Read(buf, binary.BigEndian, &packet.CRC); err != nil {
			return packet, fmt.Errorf("failed to read CRC: %w", err)
		}

		var suffix uint32
		if err := binary.Read(buf, binary.BigEndian, &suffix); err != nil {
			return packet, fmt.Errorf("failed to read suffix: %w", err)
		}

		if suffix != config.TuyaMagicSuffix {
			return packet, fmt.Errorf("invalid suffix: 0x%08X", suffix)
		}
	}

	packet.Valid = true
	packet.Encrypted = len(packet.Payload) > 0

	return packet, nil
}

// ValidatePacket validates a Tuya packet
func ValidatePacket(packet models.TuyaPacket) bool {
	if !packet.Valid {
		return false
	}
	if packet.Magic != config.TuyaMagicHeader {
		return false
	}
	// Additional validation could be added here
	return true
}
