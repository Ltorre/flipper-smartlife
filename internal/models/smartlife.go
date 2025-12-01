package models

import "time"

// SmartLifeDevice represents a discovered SmartLife/Tuya smart plug
type SmartLifeDevice struct {
	IP              string
	Port            int
	MAC             string
	DeviceID        string
	LocalKey        string
	ProductKey      string
	Model           string
	Firmware        string
	ProtocolVersion string
	LastSeen        time.Time
	Status          string // "online", "offline", "accessible"

	DPS             map[string]interface{} // Device Property Set
	SupportedDPS    map[string]string      // DPS key descriptions
	VulnerableKeys  []string               // Known weak keys
	Vulnerabilities []Vulnerability
}

// Vulnerability represents a security weakness
type Vulnerability struct {
	CVE         string
	Description string
	Severity    string
	Exploitable bool
	Details     map[string]interface{}
}

// TuyaPacket represents a Tuya protocol packet
type TuyaPacket struct {
	Magic     uint32
	Sequence  uint32
	Command   uint32
	RetCode   uint32
	Payload   []byte
	CRC       uint32
	Valid     bool
	Encrypted bool
	Timestamp time.Time
}

// DPSCommand represents a device property command
type DPSCommand struct {
	DeviceID  string
	DPS       map[string]interface{}
	Timestamp int64
}

// DeviceInfo contains device identification information
type DeviceInfo struct {
	DeviceID        string
	ProductKey      string
	Model           string
	Firmware        string
	ProtocolVersion string
	IP              string
	Port            int
	SupportedDPS    map[string]string
}

// DiscoveryResult contains discovered devices
type DiscoveryResult struct {
	Method       string // "mdns", "broadcast", "scan"
	DevicesFound int
	Devices      []*SmartLifeDevice
	Duration     time.Duration
	Errors       []string
}

// ScanOptions contains scanning configuration
type ScanOptions struct {
	Subnet         string
	Timeout        time.Duration
	MaxConcurrency int
	Method         string // "mdns", "broadcast", "all"
}

// ExploitResult contains exploitation results
type ExploitResult struct {
	Success  bool
	DeviceID string
	IP       string
	Method   string
	Response []byte
	Error    error
	Duration time.Duration
}

// CaptureSession represents a traffic capture session
type CaptureSession struct {
	DeviceIP    string
	StartTime   time.Time
	EndTime     time.Time
	Packets     []*TuyaPacket
	PacketCount int
}
