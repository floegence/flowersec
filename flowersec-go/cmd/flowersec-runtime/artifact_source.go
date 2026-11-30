package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	flowersec "github.com/floegence/flowersec/flowersec-go/v7"
	"github.com/floegence/flowersec/flowersec-go/v7/internal/artifactv3"
)

type socketArtifactSource struct {
	path    string
	spends  *os.Root
	timeout time.Duration
}

func validateArtifactSocket(path string) error {
	parent, err := os.Lstat(filepath.Dir(path))
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		return errors.New("artifact_socket requires an absolute socket path in a private directory (0700)")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return errors.New("artifact_socket must name a Unix socket")
	}
	return nil
}

func (source *socketArtifactSource) Acquire(ctx context.Context) (flowersec.ArtifactLease, *flowersec.ArtifactSourceError) {
	if err := validateArtifactSocket(source.path); err != nil {
		return flowersec.ArtifactLease{}, flowersec.NewTerminalArtifactSourceError(err)
	}
	ctx, cancel := context.WithTimeout(ctx, source.timeout)
	defer cancel()
	var dialer net.Dialer
	connection, err := dialer.DialContext(ctx, "unix", source.path)
	if err != nil {
		return flowersec.ArtifactLease{}, flowersec.NewRetryableArtifactSourceError(errors.New("artifact source unavailable"))
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	raw, err := io.ReadAll(io.LimitReader(connection, artifactv3.MaxArtifactJSONBytes+1))
	defer clear(raw)
	if err != nil || len(raw) == 0 {
		return flowersec.ArtifactLease{}, flowersec.NewRetryableArtifactSourceError(errors.New("artifact source interrupted"))
	}
	artifact, err := parseDirectArtifact(raw)
	if err != nil {
		return flowersec.ArtifactLease{}, flowersec.NewTerminalArtifactSourceError(err)
	}
	mark := func(context.Context) error { return markDirectSpend(source.spends, artifact.LookupKey()) }
	lease, err := flowersec.NewArtifactLeaseWithRetirement(artifact, mark, mark)
	if err != nil {
		return flowersec.ArtifactLease{}, flowersec.NewTerminalArtifactSourceError(err)
	}
	return lease, nil
}
