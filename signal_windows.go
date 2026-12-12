//go:build windows

package main

import (
	"os"
	"os/signal"
)

func waitSignal() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	<-ch
}
