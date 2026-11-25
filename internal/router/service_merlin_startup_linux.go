//go:build linux

package router

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func readExistingMerlinStartupScript(path string) ([]byte, bool, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if err == unix.ENOENT {
			return nil, false, nil
		}
		if err == unix.ELOOP {
			return nil, true, fmt.Errorf("startup script is not a regular file: %s", path)
		}
		return nil, false, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return nil, true, fmt.Errorf("could not wrap startup script descriptor: %s", path)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, true, err
	}
	if !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("startup script is not a regular file: %s", path)
	}
	buf, err := io.ReadAll(f)
	if err != nil {
		return nil, true, err
	}
	return buf, true, nil
}

func prepareExistingMerlinStartupScript(path string, expected, legacy []byte) (exists bool, retErr error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if err == unix.ENOENT {
			return false, nil
		}
		if err == unix.ELOOP {
			return true, fmt.Errorf("startup script is not a regular file: %s", path)
		}
		return false, err
	}

	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return true, fmt.Errorf("could not wrap startup script descriptor: %s", path)
	}
	defer func() {
		if err := f.Close(); retErr == nil && err != nil {
			retErr = err
		}
	}()

	info, err := f.Stat()
	if err != nil {
		return true, err
	}
	if !info.Mode().IsRegular() {
		return true, fmt.Errorf("startup script is not a regular file: %s", path)
	}

	got, err := io.ReadAll(f)
	if err != nil {
		return true, err
	}
	needsMigration := bytes.Equal(got, legacy) && !bytes.Equal(got, expected)
	if !bytes.Equal(got, expected) && !needsMigration {
		return true, fmt.Errorf("already installed with different startup script: %s", path)
	}

	if needsMigration {
		// Build the replacement completely in the same directory and publish it
		// with rename(2). The legacy inode is never truncated, so ENOSPC/EIO while
		// writing the new script leaves the previously working service intact.
		if err := replaceMerlinStartupScriptAtomically(path, expected, got, info); err != nil {
			return true, err
		}
		return true, nil
	}

	// Current script: mode/content validation stays descriptor-pinned.
	if err := f.Chmod(0755); err != nil {
		return true, err
	}
	if err := f.Sync(); err != nil {
		return true, err
	}
	pathInfo, err := os.Lstat(path)
	if err != nil {
		return true, err
	}
	if !os.SameFile(info, pathInfo) {
		return true, fmt.Errorf("startup script changed during preparation: %s", path)
	}
	return true, nil
}

func replaceMerlinStartupScriptAtomically(path string, expected, legacy []byte, originalInfo os.FileInfo) (retErr error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".ctrld-migrate-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	removeTmp := true
	defer func() {
		_ = tmp.Close()
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0755); err != nil {
		return err
	}
	if _, err := tmp.Write(expected); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	preparedInfo, err := tmp.Stat()
	if err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	// Atomically exchange the prepared replacement with whatever currently
	// occupies path. This avoids the TOCTOU window of "Lstat then Rename": after
	// the exchange, tmpPath names the exact previous target and can be validated
	// by inode and bytes. If another actor changed/replaced the legacy script,
	// swap the files back and leave their content untouched.
	if err := renameExchange(tmpPath, path); err != nil {
		if !exchangeUnsupported(err) {
			return fmt.Errorf("atomic startup-script exchange: %w", err)
		}
		// JFFS2 rejects RENAME_EXCHANGE with EINVAL, and the 2.6.36 kernels on
		// older Merlin models have no renameat2 at all. Check the target the
		// same way the exchange path does, then publish with a plain rename.
		// This leaves a short window between the check and the rename.
		if err := checkLegacyStartupScript(path, legacy, originalInfo); err != nil {
			return err
		}
		if err := os.Rename(tmpPath, path); err != nil {
			return err
		}
		removeTmp = false
		return syncMerlinServiceDir(dir)
	}

	rollbackExchange := func(cause error) error {
		// Do not exchange back by pathname unless path still names the exact
		// prepared inode and bytes that this invocation installed. An external
		// actor may have replaced or edited path after our first exchange; blindly
		// exchanging in that case would overwrite their change with the legacy
		// file. If ownership is no longer provable, preserve the captured legacy
		// inode at tmpPath as a quarantine artifact instead.
		pathInfo, statErr := os.Lstat(path)
		if statErr != nil || !pathInfo.Mode().IsRegular() || !os.SameFile(preparedInfo, pathInfo) {
			removeTmp = false
			_ = syncMerlinServiceDir(dir)
			if statErr != nil {
				return fmt.Errorf("%v; cannot safely restore startup script after exchange: %w; legacy preserved at %s", cause, statErr, tmpPath)
			}
			return fmt.Errorf("%v; startup script changed after exchange; legacy preserved at %s", cause, tmpPath)
		}
		pathBytes, exists, readErr := readExistingMerlinStartupScript(path)
		if readErr != nil || !exists || !bytes.Equal(pathBytes, expected) {
			removeTmp = false
			_ = syncMerlinServiceDir(dir)
			if readErr != nil {
				return fmt.Errorf("%v; cannot verify replacement before rollback: %w; legacy preserved at %s", cause, readErr, tmpPath)
			}
			return fmt.Errorf("%v; replacement changed after exchange; legacy preserved at %s", cause, tmpPath)
		}

		if err := renameExchange(tmpPath, path); err != nil {
			removeTmp = false
			_ = syncMerlinServiceDir(dir)
			return fmt.Errorf("%v; failed to restore startup script after exchange: %w; legacy preserved at %s", cause, err, tmpPath)
		}
		if err := syncMerlinServiceDir(dir); err != nil {
			return fmt.Errorf("%v; startup script restored but directory sync failed: %w", cause, err)
		}
		return cause
	}

	oldInfo, err := os.Lstat(tmpPath)
	if err != nil {
		return rollbackExchange(err)
	}
	if !oldInfo.Mode().IsRegular() || !os.SameFile(originalInfo, oldInfo) {
		return rollbackExchange(fmt.Errorf("startup script changed before migration publish: %s", path))
	}

	oldBytes, exists, err := readExistingMerlinStartupScript(tmpPath)
	if err != nil {
		return rollbackExchange(err)
	}
	if !exists || !bytes.Equal(oldBytes, legacy) {
		return rollbackExchange(fmt.Errorf("startup script contents changed before migration publish: %s", path))
	}

	// The exchange is now proven to have replaced exactly the ctrld-owned
	// legacy inode/bytes. Remove the old hard target and make the directory
	// updates durable.
	if err := os.Remove(tmpPath); err != nil {
		return err
	}
	if err := syncMerlinServiceDir(dir); err != nil {
		return err
	}
	return nil
}

// renameExchange atomically swaps oldpath and newpath. It is a variable so
// tests can simulate a filesystem or kernel without RENAME_EXCHANGE.
var renameExchange = func(oldpath, newpath string) error {
	return unix.Renameat2(unix.AT_FDCWD, oldpath, unix.AT_FDCWD, newpath, unix.RENAME_EXCHANGE)
}

// exchangeUnsupported reports whether err means RENAME_EXCHANGE is not
// available here: EINVAL from JFFS2, ENOSYS from kernels before 3.15, or
// EOPNOTSUPP from other filesystems.
func exchangeUnsupported(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP)
}

// checkLegacyStartupScript verifies that path is still the inode in
// originalInfo and still holds the legacy bytes.
func checkLegacyStartupScript(path string, legacy []byte, originalInfo os.FileInfo) error {
	pathInfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !pathInfo.Mode().IsRegular() || !os.SameFile(originalInfo, pathInfo) {
		return fmt.Errorf("startup script changed before migration publish: %s", path)
	}
	current, exists, err := readExistingMerlinStartupScript(path)
	if err != nil {
		return err
	}
	if !exists || !bytes.Equal(current, legacy) {
		return fmt.Errorf("startup script contents changed before migration publish: %s", path)
	}
	return nil
}
