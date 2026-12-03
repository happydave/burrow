//go:build race

package burrow

// raceEnabled is true when the race detector is on. It slows the stack
// tests about tenfold.
const raceEnabled = true
