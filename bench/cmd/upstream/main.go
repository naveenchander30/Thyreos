// upstream is the application behind Traefik in the benchmark: the albedo reflector.
package main

import (
	"flag"
	"log"
	"net/http"

	"github.com/naveenchander30/thyreos/bench/internal/reflector"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:19001", "listen address")
	flag.Parse()
	log.Fatal(http.ListenAndServe(*addr, reflector.Handler()))
}
