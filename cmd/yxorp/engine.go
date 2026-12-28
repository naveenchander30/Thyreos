package main

import (
	"errors"

	"github.com/naveenchander30/yxorp/engine"
)

var errEngineNotLinked = errors.New("engine not linked yet")

// buildEngine compiles the rules cfg describes. serve calls it again on SIGHUP.
func buildEngine(cfg Config) (engine.Inspector, error) {
	return nil, errEngineNotLinked
}
