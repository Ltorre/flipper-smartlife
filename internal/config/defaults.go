package config

import "time"

const (
	// DefaultTuyaPort is the default Tuya protocol port
	DefaultTuyaPort = 6668

	// DefaultTimeout is the default connection timeout
	DefaultTimeout = 3 * time.Second

	// MaxConcurrency is the max concurrent operations
	MaxConcurrency = 50

	// TuyaMagicHeader is the packet magic header
	TuyaMagicHeader = 0x000055AA

	// TuyaMagicSuffix is the packet magic suffix
	TuyaMagicSuffix = 0x0000AA55

	// ProtocolVersion3_1 is Tuya protocol version 3.1
	ProtocolVersion3_1 = "3.1"

	// ProtocolVersion3_3 is Tuya protocol version 3.3
	ProtocolVersion3_3 = "3.3"
)

// Common DPS (Device Property Set) keys for SmartLife plugs
var CommonDPSKeys = map[string]string{
	"1":  "On/Off",
	"2":  "Brightness",
	"3":  "Color Mode",
	"4":  "Color Value (RGB)",
	"5":  "Power State",
	"6":  "Energy (mWh)",
	"7":  "Current (mA)",
	"8":  "Voltage (V)",
	"9":  "Temperature",
	"10": "Timer/Schedule",
	"11": "Night Mode",
	"12": "Standby Power",
}

// CommonLocalKeys contains frequently found local keys
var CommonLocalKeys = []string{
	"0000000000000000",
	"1111111111111111",
	"ffffffffffffffff",
	"00000000000000000000",
	"11111111111111111111",
	"smartlife",
	"tuya1234",
	"default_key",
}

// TuyaCommands are protocol command codes
const (
	CommandHeartbeat = 0x09
	CommandStatus    = 0x08
	CommandControl   = 0x07
	CommandQuery     = 0x0A
	CommandUpdate    = 0x0E
)

// KnownVulnerabilities in Tuya devices
var KnownVulnerabilities = map[string]struct {
	CVE         string
	Description string
	Severity    string
	Affected    []string
}{
	"WEAK_KEY": {
		CVE:         "WEAK_KEY",
		Description: "Weak or default local encryption key",
		Severity:    "high",
		Affected:    []string{"*"},
	},
	"REPLAY_ATTACK": {
		CVE:         "REPLAY_ATTACK",
		Description: "Vulnerable to command replay attacks",
		Severity:    "medium",
		Affected:    []string{"3.1", "3.2"},
	},
	"NO_VALIDATION": {
		CVE:         "NO_VALIDATION",
		Description: "No sequence number validation",
		Severity:    "medium",
		Affected:    []string{"3.1"},
	},
}

// DeviceModels maps model identifiers to device information
var DeviceModels = map[string]struct {
	Model           string
	Description     string
	DefaultDPS      []string
	Vulnerabilities []string
}{
	"SmartPlug-16A": {
		Model:           "SmartLife Smart Plug 16A",
		Description:     "WiFi Smart Plug with energy monitoring",
		DefaultDPS:      []string{"1", "5", "6", "7", "8"},
		Vulnerabilities: []string{"WEAK_KEY", "REPLAY_ATTACK"},
	},
	"SmartPlug-Mini": {
		Model:           "SmartLife Mini Smart Plug",
		Description:     "Compact WiFi Smart Plug",
		DefaultDPS:      []string{"1", "5"},
		Vulnerabilities: []string{"WEAK_KEY"},
	},
}
