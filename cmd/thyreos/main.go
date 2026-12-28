// Command thyreos runs the WAF as a service next to Traefik.
//
//	thyreos serve   [-config thyreos.yml] [flags]     answer the Traefik plugin and ForwardAuth
//	thyreos check   [-config thyreos.yml]             validate the configuration and the rules
//	thyreos explain [-config thyreos.yml] [file]      explain the decision on one raw HTTP request
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const usage = `usage: thyreos <command> [flags]

  serve     answer the Traefik plugin and ForwardAuth
  check     validate the configuration and the rules
  explain   read a raw HTTP request (file or standard input) and explain the decision

"thyreos <command> -h" lists the flags.
`

// errUsage is a wrong command line: exit code 2 instead of 1.
var errUsage = errors.New("usage")

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "serve":
		err = serve(args[1:], stdout, stderr)
	case "check":
		err = check(args[1:], stdout, stderr)
	case "explain":
		err = explain(args[1:], stdin, stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "thyreos: unknown command %q\n%s", args[0], usage)
		return 2
	}
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		return 2
	}
	fmt.Fprintln(stderr, "thyreos:", err)
	return 1
}

// parseFlags reports flag errors as errUsage; the flag package has printed them already.
func parseFlags(fs *flag.FlagSet, args []string, maxArgs int) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if fs.NArg() > maxArgs {
		fmt.Fprintf(fs.Output(), "unexpected argument %q\n", fs.Arg(maxArgs))
		return errUsage
	}
	return nil
}
