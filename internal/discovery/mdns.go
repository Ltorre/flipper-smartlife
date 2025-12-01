package discovery

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/davehops/smartlife-exploit/internal/config"
	"github.com/davehops/smartlife-exploit/internal/models"
	"github.com/davehops/smartlife-exploit/pkg/logger"
	"github.com/grandcat/zeroconf"
)

// DiscoverViaMDNS discovers SmartLife devices using mDNS/Bonjour
func DiscoverViaMDNS(timeout time.Duration) ([]*models.SmartLifeDevice, error) {
	logger.Info("Starting mDNS discovery...")

	resolver, err := zeroconf.NewResolver(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create mDNS resolver: %w", err)
	}

	entries := make(chan *zeroconf.ServiceEntry)
	devices := make([]*models.SmartLifeDevice, 0)

	go func() {
		for entry := range entries {
			if isTuyaDevice(entry) {
				device := parseMDNSEntry(entry)
				devices = append(devices, device)
				logger.Infof("Discovered device: %s at %s", device.DeviceID, device.IP)
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Look for Tuya/SmartLife services
	err = resolver.Browse(ctx, "_tuya._tcp", "local.", entries)
	if err != nil {
		logger.Warnf("mDNS browse failed: %v", err)
	}

	<-ctx.Done()
	close(entries)

	logger.Infof("mDNS discovery complete. Found %d devices", len(devices))
	return devices, nil
}

func isTuyaDevice(entry *zeroconf.ServiceEntry) bool {
	if entry == nil {
		return false
	}
	// Check for Tuya/SmartLife identifiers
	for _, txt := range entry.Text {
		if contains(txt, "tuya") || contains(txt, "smartlife") {
			return true
		}
	}
	return len(entry.AddrIPv4) > 0
}

func parseMDNSEntry(entry *zeroconf.ServiceEntry) *models.SmartLifeDevice {
	device := &models.SmartLifeDevice{
		Port:     entry.Port,
		LastSeen: time.Now(),
		Status:   "online",
		DPS:      make(map[string]interface{}),
	}

	if len(entry.AddrIPv4) > 0 {
		device.IP = entry.AddrIPv4[0].String()
	}

	// Extract device info from TXT records
	for _, txt := range entry.Text {
		logger.Debugf("TXT record: %s", txt)
		// Parse TXT records for device ID, etc.
	}

	return device
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && s[:len(substr)] == substr
}

// ProbeViaBroadcast discovers devices using UDP broadcast
func ProbeViaBroadcast(subnet string, timeout time.Duration) ([]*models.SmartLifeDevice, error) {
	logger.Infof("Starting broadcast discovery on %s", subnet)

	// TODO: Implement UDP broadcast probing
	// This is a simplified placeholder
	devices := make([]*models.SmartLifeDevice, 0)

	return devices, nil
}

// IdentifySmartLifeDevice identifies if an IP is a SmartLife device
func IdentifySmartLifeDevice(ip string, port int) (*models.DeviceInfo, error) {
	address := fmt.Sprintf("%s:%d", ip, port)

	conn, err := net.DialTimeout("tcp", address, config.DefaultTimeout)
	if err != nil {
		return nil, fmt.Errorf("connection failed: %w", err)
	}
	defer conn.Close()

	// TODO: Send Tuya protocol probe
	info := &models.DeviceInfo{
		IP:   ip,
		Port: port,
	}

	return info, nil
}
