package mobilebridge

import "sync"

var destinationFamilyMu sync.Mutex
var destinationFamily = "both"

func currentDestinationFamily() string {
	destinationFamilyMu.Lock()
	defer destinationFamilyMu.Unlock()
	return destinationFamily
}
