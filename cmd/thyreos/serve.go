package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/naveenchander30/thyreos/engine"
	"github.com/naveenchander30/thyreos/internal/server"
)

const shutdownGrace = 15 * time.Second

func serve(args []string, stdout, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	return runServer(ctx, hup, args, stdout, stderr, buildEngine)
}

// configFlags adds -config and the flags that override it. load reads the file again each
// time it is called and returns a valid configuration.
func configFlags(fs *flag.FlagSet) (load func() (Config, error)) {
	file := fs.String("config", "", "configuration file (YAML); without one the defaults apply")
	var over Config
	fs.StringVar((*string)(&over.Mode), "mode", "", "override mode: block, detect or off")
	fs.IntVar(&over.ParanoiaLevel, "paranoia-level", 0, "override paranoia_level: 1 to 4")
	return func() (Config, error) {
		cfg, err := loadConfig(*file)
		if err != nil {
			return cfg, err
		}
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "mode":
				cfg.Mode = over.Mode
			case "paranoia-level":
				cfg.ParanoiaLevel = over.ParanoiaLevel
			case "listen", "admin-listen", "log-decisions":
				v := f.Value.String()
				switch f.Name {
				case "listen":
					cfg.Listen = v
				case "admin-listen":
					cfg.AdminListen = v
				default:
					cfg.Log.Decisions = server.LogMode(v)
				}
			}
		})
		return cfg, cfg.validate()
	}
}

func runServer(ctx context.Context, hup <-chan os.Signal, args []string, stdout, stderr io.Writer, build func(Config) (engine.Inspector, error)) (err error) {
	fs := flag.NewFlagSet("thyreos serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	load := configFlags(fs)
	fs.String("listen", "", "override listen, the address for Traefik")
	fs.String("admin-listen", "", "override admin_listen; empty turns it off")
	fs.String("log-decisions", "", "override log.decisions: all, blocked, matched or none")
	if err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	cfg, err := load()
	if err != nil {
		return err
	}
	if cfg.Learn.Enabled {
		if cfg.learned, err = openLearning(cfg.Learn.File, logger); err != nil {
			return err
		}
		defer cfg.learned.save()
	}
	eng, err := build(cfg)
	if err != nil {
		return fmt.Errorf("build the engine: %w", err)
	}

	out := stdout
	var file *logFile
	if cfg.Log.File != "" {
		if file, err = openLogFile(cfg.Log.File); err != nil {
			return err
		}
		defer file.Close()
		out = file
	}
	srv, err := server.New(eng, server.Options{
		MaxBody: cfg.MaxBody, BodyLimitAction: cfg.BodyLimitAction, OnError: cfg.OnError,
		TransactionTTL: cfg.Transactions.TTL, MaxTransactions: cfg.Transactions.Max, MaxTransactionBytes: cfg.Transactions.MaxBytes,
		DecisionLog: out, LogMode: cfg.Log.Decisions, LogRedact: cfg.Log.Redact, Logger: logger,
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	if cfg.learned != nil {
		srv.HandleAdmin("GET /admin/learn/", cfg.learned.handler())
	}

	main, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer main.Close()
	var admin net.Listener
	if cfg.AdminListen != "" {
		if admin, err = net.Listen("tcp", cfg.AdminListen); err != nil {
			return err
		}
		defer admin.Close()
	}
	warnExposed(logger, main)
	logger.Info("ready", "listen", main.Addr().String(), "mode", cfg.Mode, "paranoia_level", cfg.ParanoiaLevel)

	ctx, cancel := context.WithCancel(ctx)
	if cfg.learned != nil {
		go cfg.learned.saveEvery(ctx, 5*time.Minute)
	}
	reloads := make(chan struct{})
	go func() {
		defer close(reloads)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				reload(srv, file, cfg, load, build, logger)
			}
		}
	}()
	err = srv.Serve(ctx, shutdownGrace, main, admin)
	cancel()
	<-reloads
	logger.Info("stopped")
	return err
}

func reload(srv *server.Server, file *logFile, running Config, load func() (Config, error), build func(Config) (engine.Inspector, error), logger *slog.Logger) {
	if file != nil { // so that logrotate can move the old one away
		if err := file.Reopen(); err != nil {
			logger.Error("the decision log stays on the old file", "error", err)
		}
	}
	start := time.Now()
	err := srv.Reload(func() (engine.Inspector, error) {
		cfg, err := load()
		if err != nil {
			return nil, err
		}
		if cfg.fixed() != running.fixed() {
			logger.Warn("addresses, body and transaction limits, on_error, learn and log settings only change with a restart")
		}
		cfg.learned = running.learned
		return build(cfg)
	})
	if err != nil {
		logger.Error("reload failed, the previous rules stay active", "error", err)
		return
	}
	logger.Info("rules reloaded", "took", time.Since(start).Round(time.Millisecond))
}

// warnExposed: the service trusts its callers completely, see server.Handler.
func warnExposed(logger *slog.Logger, l net.Listener) {
	if a, err := netip.ParseAddrPort(l.Addr().String()); err == nil && !a.Addr().IsLoopback() {
		logger.Warn("listening beyond loopback: only Traefik may be able to reach this address", "listen", a)
	}
}

// logFile is an append-only file that can be reopened while it is written to.
type logFile struct {
	path string
	mu   sync.Mutex
	f    *os.File
}

func openLogFile(path string) (*logFile, error) {
	l := &logFile{path: path}
	return l, l.Reopen()
}

// Reopen opens the path again; on failure the current file stays in use.
func (l *logFile) Reopen() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		_ = l.f.Close()
	}
	l.f = f
	return nil
}

func (l *logFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Write(p)
}

func (l *logFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

func check(args []string, stdout, stderr io.Writer) error {
	return runCheck(args, stdout, stderr, buildEngine)
}

func runCheck(args []string, stdout, stderr io.Writer, build func(Config) (engine.Inspector, error)) error {
	fs := flag.NewFlagSet("thyreos check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	load := configFlags(fs)
	if err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	cfg, err := load()
	if err != nil {
		return err
	}
	if eng, err := build(cfg); err != nil {
		return fmt.Errorf("rules: %w", err)
	} else if eng == nil {
		return errors.New("rules: no engine was built")
	}
	fmt.Fprintf(stdout, "ok: mode %s, paranoia level %d, blocks at score %d (requests) and %d (responses)\n",
		cfg.Mode, cfg.ParanoiaLevel, cfg.InboundThreshold, cfg.OutboundThreshold)
	return nil
}
