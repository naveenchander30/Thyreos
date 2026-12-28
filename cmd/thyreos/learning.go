package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/naveenchander30/thyreos/internal/learn"
)

// learning keeps the endpoint profiles and their file. It only watches and suggests: a rule
// takes effect when a person copies it into a file listed under rules.before_crs.
type learning struct {
	learner *learn.Learner
	file    string
	logger  *slog.Logger
	mu      sync.Mutex // one save at a time
}

func openLearning(file string, logger *slog.Logger) (*learning, error) {
	l := &learning{learner: learn.New(learn.Options{}), file: file, logger: logger}
	f, err := os.Open(file)
	if errors.Is(err, fs.ErrNotExist) {
		return l, l.write() // find out now whether the file can be written
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := l.learner.Load(f); err != nil {
		return nil, fmt.Errorf("learn.file %s: %w", file, err)
	}
	return l, nil
}

// write replaces the file in one step, so that a crash cannot leave half of one.
func (l *learning) write() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.CreateTemp(filepath.Dir(l.file), filepath.Base(l.file)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after the rename, which is fine
	if err := errors.Join(l.learner.Save(f), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), l.file)
}

func (l *learning) save() {
	if err := l.write(); err != nil {
		l.logger.Error("endpoint profiles were not saved", "error", err)
	}
}

func (l *learning) saveEvery(ctx context.Context, d time.Duration) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.save()
		}
	}
}

// handler serves, on the admin address, what was learned.
func (l *learning) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/learn/stats", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, l.learner.Stats())
	})
	mux.HandleFunc("GET /admin/learn/suggestions", func(w http.ResponseWriter, _ *http.Request) {
		s := l.learner.Suggest()
		if s == nil {
			s = []learn.Suggestion{}
		}
		writeJSON(w, s)
	})
	mux.HandleFunc("GET /admin/learn/openapi", func(w http.ResponseWriter, _ *http.Request) {
		doc, err := l.learner.OpenAPI("Learned API")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(doc)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false) // the rules are meant to be read
	_ = enc.Encode(v)
}
