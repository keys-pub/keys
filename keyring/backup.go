package keyring

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"io/ioutil"
	"os"
	"path/filepath"
	"time"

	"github.com/pkg/errors"
)

// Backup into {path}.tgz.
func Backup(path string, kr Keyring, now time.Time) error {
	file, err := ioutil.TempFile(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := file.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if err := backup(file, kr, now); err != nil {
		_ = file.Close()
		return err
	}

	if err := file.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}

	return nil
}

func backup(file *os.File, kr Keyring, now time.Time) error {
	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)

	items, err := kr.Items("")
	if err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return err
	}
	for _, item := range items {
		id := item.ID
		b := item.Data
		header := new(tar.Header)
		header.Name = id
		header.Size = int64(len(b))
		header.Mode = 0600
		header.ModTime = now
		if err := tw.WriteHeader(header); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return err
		}
		if _, err := io.Copy(tw, bytes.NewReader(item.Data)); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return err
		}
	}

	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}

	return nil
}

// Restore from path.tgz.
func Restore(path string, kr Keyring) error {
	file, err := os.OpenFile(path, os.O_RDONLY, 0) // #nosec
	if err != nil {
		return errors.Wrapf(err, "failed to open backup")
	}

	if err := restore(file, kr); err != nil {
		_ = file.Close()
		return err
	}

	return file.Close()

}

func restore(file *os.File, kr Keyring) error {
	gz, err := gzip.NewReader(file)
	if err != nil {
		return errors.Wrapf(err, "failed to open gzip")
	}

	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.Wrapf(err, "failed to read next tar")
		}

		switch header.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
			b, err := ioutil.ReadAll(tr)
			if err != nil {
				return errors.Wrapf(err, "failed to read tar")
			}

			path := header.Name
			if err := kr.Set(path, b); err != nil {
				return err
			}

		default:
			return errors.Errorf("invalid tar flag")
		}
	}

	return nil
}
