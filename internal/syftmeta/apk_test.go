package syftmeta

import (
	"context"
	"testing"

	"github.com/anchore/syft/syft/file"
	"github.com/stretchr/testify/assert"
)

func TestResolveAPKParents(t *testing.T) {
	links := map[string]string{
		"/bin": "/usr/bin", "/usr/bin": "/opt/bin",
		"/opt/bin/tool": "/vendor/tool",
		"/a":            "/b", "/b": "/a", "/self": "/self/child",
	}
	assert.Equal(t, "/opt/bin/tool", resolveAPKParents("/bin/tool", links), "leave the file link unresolved")
	assert.Empty(t, resolveAPKParents("/a/tool", links))
	assert.Empty(t, resolveAPKParents("/self/tool", links))
}

type cancelingResolver struct {
	file.Resolver
	cancel  context.CancelFunc
	walkCtx context.Context
}

func (r *cancelingResolver) AllLocations(ctx context.Context) <-chan file.Location {
	r.walkCtx = ctx
	locations := make(chan file.Location, 1)
	locations <- file.NewLocation("/bin")
	close(locations)
	r.cancel()
	return locations
}

func TestAPKSymlinksCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// A location already in flight must not trigger another metadata read.
	resolver := &cancelingResolver{cancel: cancel}
	assert.Empty(t, apkSymlinks(ctx, resolver))
	assert.ErrorIs(t, resolver.walkCtx.Err(), context.Canceled)
}
