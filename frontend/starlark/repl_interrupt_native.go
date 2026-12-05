//go:build !js && !wasip1

package starlarkfrontend

import (
	"os"
	"os/signal"
)

// Native terminals deliver Ctrl-C (SIGINT) to the REPL while a statement is
// evaluating. At the prompt the signal keeps its default behaviour.
func init() {
	replInterrupts = func() (<-chan struct{}, func()) {
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, os.Interrupt)
		interrupts := make(chan struct{})
		done := make(chan struct{})
		go func() {
			select {
			case <-signals:
				close(interrupts)
			case <-done:
			}
		}()
		return interrupts, func() {
			signal.Stop(signals)
			close(done)
		}
	}
}
