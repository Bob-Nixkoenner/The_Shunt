package splitstack

import "github.com/Bob-Nixkoenner/the_shunt/internal/probe"

// The tests run leak tests against local fake services: the IPv6 probe
// would go to the real api6.ipify.org and wait for its time limit.
func init() { probe.IP6URL = "" }
