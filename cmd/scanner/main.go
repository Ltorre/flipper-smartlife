package main

import (
	"fmt"
	"os"
	"time"

	"github.com/davehops/smartlife-exploit/internal/discovery"
	"github.com/davehops/smartlife-exploit/pkg/logger"
	"github.com/spf13/cobra"
)

var (
	verbose bool
	timeout time.Duration
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "smartlife-scanner",
		Short: "SmartLife/Tuya Smart Plug Discovery Tool",
		Long:  `Discovers SmartLife smart plugs on the local network using mDNS and broadcast probing.`,
	}

	discoverCmd := &cobra.Command{
		Use:   "discover",
		Short: "Discover SmartLife devices on network",
		Run:   runDiscover,
	}

	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output")
	rootCmd.PersistentFlags().DurationVar(&timeout, "timeout", 10*time.Second, "Discovery timeout")

	rootCmd.AddCommand(discoverCmd)

	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func runDiscover(cmd *cobra.Command, args []string) {
	logger.SetVerbose(verbose)
	logger.Info("Starting SmartLife device discovery...")

	devices, err := discovery.DiscoverViaMDNS(timeout)
	if err != nil {
		logger.Errorf("Discovery failed: %v", err)
		return
	}

	fmt.Printf("\n📱 Found %d SmartLife devices:\n\n", len(devices))

	for i, device := range devices {
		fmt.Printf("Device #%d\n", i+1)
		fmt.Printf("   IP: %s:%d\n", device.IP, device.Port)
		fmt.Printf("   Device ID: %s\n", device.DeviceID)
		fmt.Printf("   Status: %s\n", device.Status)
		fmt.Println()
	}

	if len(devices) == 0 {
		fmt.Println("❌ No devices found. Ensure devices are on the same network.")
	}
}
