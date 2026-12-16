//go:build darwin

package scriptlab

import (
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

var (
	draftProtocol = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	draftName     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}\.py$`)
)

// SaveDraft publishes a new script without changing the active interceptor.
// All filesystem errors are bare errno values so they cannot reveal local paths.
func SaveDraft(home, protocol, filename, source string) error {
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || home == "/" ||
		!draftProtocol.MatchString(protocol) || !draftName.MatchString(filename) ||
		len(source) == 0 || len(source) > MaxSource || !utf8.ValidString(source) {
		return os.ErrInvalid
	}

	// Pin each checked directory. A concurrent rename cannot redirect subsequent
	// operations through a replacement symlink, even in the path to the home.
	dir := unix.AT_FDCWD
	for _, part := range []string{home, "Library", "Application Support", "MacKMS", "Interceptors", protocol} {
		const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW_ANY
		fd, err := unix.Openat(dir, part, flags, 0)
		if err == unix.ENOENT && dir != unix.AT_FDCWD {
			if err = unix.Mkdirat(dir, part, 0o700); err != nil && err != unix.EEXIST {
				return err
			}
			fd, err = unix.Openat(dir, part, flags, 0)
		}
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil {
			return err
		}
		if st.Uid != uint32(os.Geteuid()) || st.Mode&0o022 != 0 {
			return os.ErrPermission
		}
		dir = fd
	}

	// Keep partial writes invisible to the GUI. RENAME_EXCL atomically refuses
	// any existing destination, including a dangling symlink.
	tmp := ".draft-" + rand.Text()
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	n, err := unix.Write(fd, []byte(source))
	if err == nil && n != len(source) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = unix.Fsync(fd)
	}
	if closeErr := unix.Close(fd); err == nil {
		err = closeErr
	}
	if err == nil {
		err = unix.RenameatxNp(dir, tmp, dir, filename, unix.RENAME_EXCL)
	}
	if err != nil {
		unix.Unlinkat(dir, tmp, 0)
	}
	return err
}
