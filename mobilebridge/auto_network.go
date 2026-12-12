package mobilebridge

// cdnCacheNetwork identifies the currently attached route network so verified
// CDN edge caches are keyed to it and are not reused across a handover.
func cdnCacheNetwork() string {
	if currentRouteNetworkToken() == "" {
		return ""
	}
	return routeNetworkHash()
}
