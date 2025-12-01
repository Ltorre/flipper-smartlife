package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"

	"github.com/davehops/smartlife-exploit/internal/config"
	"github.com/davehops/smartlife-exploit/internal/models"
)

// BuildTuyaPacket builds a complete Tuya protocol packet
func BuildTuyaPacket(devID, localKey string, dps map[string]interface{}, command uint32) ([]byte, error) {
	// Build JSON payload
	payload := models.DPSCommand{
		DeviceID:  devID,
		DPS:       dps,
		Timestamp: time.Now().Unix(),
	}

	jsonData, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}

	// Encrypt payload
	key := []byte(localKey)
	if len(key) != 16 {
		// Try to derive key
		key = MD5LocalKey(localKey)
	}

	encrypted, err := AESEncryptECB(jsonData, key)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt: %w", err)
	}

	// Build packet
	buf := new(bytes.Buffer)

	// Header
	binary.Write(buf, binary.BigEndian, uint32(config.TuyaMagicHeader))
	binary.Write(buf, binary.BigEndian, uint32(0)) // Sequence
	binary.Write(buf, binary.BigEndian, command)
	binary.Write(buf, binary.BigEndian, uint32(len(encrypted)))

	// Encrypted payload
	buf.Write(encrypted)

	// CRC
	crc := CalculateCRC32Tuya(buf.Bytes())
	binary.Write(buf, binary.BigEndian, crc)

	// Suffix
	binary.Write(buf, binary.BigEndian, uint32(config.TuyaMagicSuffix))

	return buf.Bytes(), nil
}

// ParseTuyaPacket parses and decrypts a Tuya packet
func ParseTuyaPacket(data []byte, localKey string) (map[string]interface{}, error) {
	// Parse packet structure
	packet, err := ParsePacketStructure(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse packet: %w", err)
	}

	if !packet.Valid {
		return nil, fmt.Errorf("invalid packet")
	}

	// Decrypt payload
	key := []byte(localKey)
	if len(key) != 16 {
		key = MD5LocalKey(localKey)
	}

	decrypted, err := AESDecryptECB(packet.Payload, key)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt: %w", err)
	}

	// Parse JSON
	var result map[string]interface{}
	if err := json.Unmarshal(decrypted, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JSON: %w", err)
	}

	return result, nil
}

// BuildHeartbeat builds a heartbeat packet
func BuildHeartbeat(devID string) []byte {
	buf := new(bytes.Buffer)

	binary.Write(buf, binary.BigEndian, uint32(config.TuyaMagicHeader))
	binary.Write(buf, binary.BigEndian, uint32(0))
	binary.Write(buf, binary.BigEndian, uint32(config.CommandHeartbeat))
	binary.Write(buf, binary.BigEndian, uint32(0))

	crc := CalculateCRC32Tuya(buf.Bytes())
	binary.Write(buf, binary.BigEndian, crc)
	binary.Write(buf, binary.BigEndian, uint32(config.TuyaMagicSuffix))

	return buf.Bytes()
}

// BuildStatusQuery builds a status query packet
func BuildStatusQuery(devID, localKey string) ([]byte, error) {
	return BuildTuyaPacket(devID, localKey, map[string]interface{}{}, config.CommandStatus)
}

// BuildControlCommand builds a control command packet
func BuildControlCommand(devID, localKey string, dps map[string]interface{}) ([]byte, error) {
	return BuildTuyaPacket(devID, localKey, dps, config.CommandControl)
}
