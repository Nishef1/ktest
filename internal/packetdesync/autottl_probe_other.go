//go:build !linux

package packetdesync

func defaultLiveTTLProbe(_ LiveTTLProbeConfig) TTLProbeFunc {
	return nil
}
