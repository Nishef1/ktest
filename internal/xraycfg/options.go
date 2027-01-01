package xraycfg

import "sync/atomic"

type Options struct {
	LogLevel  string
	Sniffing  bool
	RouteOnly bool
}

var options atomic.Pointer[Options]

func SetOptions(o Options) { options.Store(&o) }

func current() Options {
	if o := options.Load(); o != nil {
		return *o
	}
	return Options{LogLevel: "warning", Sniffing: true}
}
