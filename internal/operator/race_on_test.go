//go:build race

package operator

// raceEnabled thins out the largest tests: RE2 is some 20 times slower under the race detector.
const raceEnabled = true
