package lab

import (
	"context"
	"fmt"
	"sync"

	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

// MediaTemplates keeps a separate construction cache for each recipe.
type MediaTemplates struct{ recipes sync.Map }

func (t *MediaTemplates) forRecipe(id string) *MediaTemplate {
	if t == nil {
		return nil
	}
	cache, _ := t.recipes.LoadOrStore(id, new(MediaTemplate))
	return cache.(*MediaTemplate)
}

// MediaTemplate retains one in-memory construction keyed by its original media.
type MediaTemplate struct {
	mu        sync.Mutex
	ready     *preparedMedia
	preparing map[string]starlark.Value
	prepared  chan struct{}
}

type preparedMedia struct {
	media      map[string]starlark.Value
	checkpoint starlark.Value
}

type versionedMedia interface {
	SameMediaVersion(starfile.File) bool
}

func sameTemplateMedia(a, b map[string]starlark.Value) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	for key, value := range a {
		saved, ok := value.(versionedMedia)
		current, fileOK := b[key].(starfile.File)
		if !ok || !fileOK || !saved.SameMediaVersion(current) {
			return false
		}
	}
	return true
}

func (t *MediaTemplate) checkpoint(ctx context.Context, media map[string]starlark.Value, prepare func() (starlark.Value, error)) (starlark.Value, error) {
	if t == nil {
		return starlark.None, nil
	}
	for {
		t.mu.Lock()
		if t.ready != nil && sameTemplateMedia(t.ready.media, media) {
			result := t.ready.checkpoint
			t.mu.Unlock()
			return result, nil
		}
		if t.prepared != nil && (prepare != nil || sameTemplateMedia(t.preparing, media)) {
			done := t.prepared
			t.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if prepare == nil {
			t.mu.Unlock()
			return starlark.None, nil
		}
		if !sameTemplateMedia(media, media) {
			t.mu.Unlock()
			return nil, fmt.Errorf("template requires identifiable original media")
		}
		done := make(chan struct{})
		t.preparing, t.prepared = media, done
		t.mu.Unlock()

		result, err := prepare()

		t.mu.Lock()
		if err == nil {
			t.ready = &preparedMedia{media, result}
		}
		t.preparing, t.prepared = nil, nil
		close(done)
		t.mu.Unlock()
		return result, err
	}
}

// PrepareTemplate runs the recipe with cache preparation enabled and releases the guest.
func (f StarFactory) PrepareTemplate(ctx context.Context, recipe Recipe, config map[string]any, log func(string)) error {
	request := StartRequest{
		Node:   Node{ID: recipe.ID, Recipe: recipe.ID, Config: config},
		Recipe: recipe, Log: log,
		Phase: func(_, message string) { log(message) },
	}
	guest, err := f.start(ctx, request, true)
	if err != nil {
		return err
	}
	return guest.Close()
}
