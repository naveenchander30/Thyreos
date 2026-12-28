// Package e2e runs the plugin and ForwardAuth inside a real Traefik, with a fake rule engine
// behind the real service:
//
//	TRAEFIK_BIN=/path/to/traefik go test -tags e2e ./deploy/e2e
//
// Without TRAEFIK_BIN it uses bench/.run/bin/traefik. It listens on 127.0.0.1:21009 to 21023.
package e2e
