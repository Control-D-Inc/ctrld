// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package dns

// ctrld: upstream registers this hook from tailscale.com/feature/linuxdnsfight,
// which sets the hook of tailscale.com/net/dns, not of this fork. This file is
// a copy of that feature, registered on this package, so ctrld keeps watching
// /etc/resolv.conf for changes by other programs.

import (
	"context"
	"fmt"

	"github.com/illarion/gonotify/v3"
)

func init() {
	HookWatchFile.Set(inotifyWatchFile)
}

// inotifyWatchFile sets up an inotify watch for a given directory and
// calls the callback function every time a particular file is changed.
// The filename should be located in the provided directory.
func inotifyWatchFile(ctx context.Context, dir, filename string, cb func()) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	const events = gonotify.IN_ATTRIB |
		gonotify.IN_CLOSE_WRITE |
		gonotify.IN_CREATE |
		gonotify.IN_DELETE |
		gonotify.IN_MODIFY |
		gonotify.IN_MOVE

	watcher, err := gonotify.NewDirWatcher(ctx, events, dir)
	if err != nil {
		return fmt.Errorf("NewDirWatcher: %w", err)
	}

	for {
		select {
		case event := <-watcher.C:
			if event.Name == filename {
				cb()
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
