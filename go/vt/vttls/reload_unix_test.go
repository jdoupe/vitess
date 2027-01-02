//go:build !windows

/*
Copyright 2026 The Vitess Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package vttls

import (
	"errors"
	"os"
	"path"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"vitess.io/vitess/go/vt/tlstest"
)

// replaceWithNamedPipe replaces the file at path with a named pipe that no
// process writes to, as one whose one-shot writer has exited is.
func replaceWithNamedPipe(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.Remove(path))
	require.NoError(t, syscall.Mkfifo(path, 0o600))
}

// returnsWithin runs reload, which may read the named pipes pipes, and returns
// its error, failing the test if it does not return within 30 seconds. It then
// releases the reads that reload waits on, one by one, so that a reload left
// waiting on a pipe does not hold up the tests after this one.
func returnsWithin(t *testing.T, reload func() error, pipes ...string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- reload() }()
	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
		t.Errorf("a reload must not wait on the named pipes %v", pipes)
	}
	for {
		for _, pipe := range pipes {
			// Opening a named pipe to write without waiting succeeds only
			// while a reader waits on it, and closing it ends that reader's
			// read.
			if w, err := os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				w.Close()
			}
		}
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// TestReadTLSFileLeavesANamedPipeToItsWriter checks that a reload refuses a
// named pipe without opening it, so that a writer that waits for the pipe's
// reader, and serves it once, still serves what it holds to the read that
// takes the pipe as it is, as ClientConfig does: a reload that opened the pipe
// to examine it would wake that writer, and closing the pipe again would leave
// its write with no reader.
func TestReadTLSFileLeavesANamedPipeToItsWriter(t *testing.T) {
	pipe := path.Join(t.TempDir(), "crl.pem")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	want := []byte("what the writer serves once\n")
	written := make(chan error, 1)
	go writeNamedPipeOnce(pipe, want, written)
	require.Eventually(t, writerWaitsToOpenANamedPipe, 30*time.Second, time.Millisecond, "the writer must come to wait for a reader of the named pipe")

	// Reloads refuse the pipe while the writer waits on it: one that opened the
	// pipe would wake the writer, which would then be done before any reader
	// took what it serves, and the read below would wait for another writer.
	for range 10 {
		_, err := readTLSFile(pipe, true)
		require.ErrorContains(t, err, pipe+" is a named pipe, not a regular file")
	}
	select {
	case err := <-written:
		require.Fail(t, "a reload that refused a named pipe must leave its writer waiting for a reader", "the writer was done, with %v", err)
	default:
	}

	var got []byte
	err := returnsWithin(t, func() error {
		var err error
		got, err = readTLSFile(pipe, false)
		return err
	}, pipe)
	require.NoError(t, err)
	require.Equal(t, want, got, "the writer of a named pipe that a reload refused must still serve what it holds to the next reader")
	require.NoError(t, <-written)
}

// writeNamedPipeOnce writes contents to the first reader of the named pipe at
// name, which its open waits for, and sends the error of the write on written.
func writeNamedPipeOnce(name string, contents []byte, written chan<- error) {
	w, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		written <- err
		return
	}
	_, err = w.Write(contents)
	written <- errors.Join(err, w.Close())
}

// writerWaitsToOpenANamedPipe reports whether a goroutine that runs
// writeNamedPipeOnce waits in the system call that opens the pipe, which
// returns only once a reader opens the pipe too.
func writerWaitsToOpenANamedPipe() bool {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, " [syscall") && strings.Contains(g, "os.OpenFile(") && strings.Contains(g, ".writeNamedPipeOnce(") {
			return true
		}
	}
	return false
}

// TestFirstLoadsDoNotWaitOnAFirstLoadReadingANamedPipe checks that a client's
// first load that reads a named pipe, which waits for the pipe's writer, holds
// up neither the first load of another client's files nor a reload, whether
// the pipe is its CA file, or, in a process that does not reload its files,
// its CRL file. The load of each path once waited only for loads of that path.
func TestFirstLoadsDoNotWaitOnAFirstLoadReadingANamedPipe(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reloaded bool
		pipeCRL  bool
	}{
		{name: "a CA file, in a process that reloads its files", reloaded: true},
		{name: "a CA file, in a process that does not reload its files"},
		{name: "a CRL file, in a process that does not reload its files", pipeCRL: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetFilesReloadedForTest(t, tc.reloaded)
			// The reload must not report the files of the tests before.
			ResetCachedFilesForTest(t)
			certs := tlstest.CreateClientServerCertPairs(t.TempDir())
			other := tlstest.CreateClientServerCertPairs(t.TempDir())
			live := t.TempDir()
			ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
			copyFile(t, ca, certs.ServerCA)
			copyFile(t, crl, certs.ServerCRL)
			pipe, served := ca, certs.ServerCA
			if tc.pipeCRL {
				pipe, served = crl, certs.ServerCRL
			}
			contents, err := os.ReadFile(served)
			require.NoError(t, err)
			replaceWithNamedPipe(t, pipe)

			built := make(chan error, 1)
			go func() {
				_, err := ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
				built <- err
			}()
			// Opening the pipe to write succeeds once the first load opened it
			// to read, and the first load's read then waits for what is written.
			var writer *os.File
			require.Eventually(t, func() bool {
				writer, err = os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0)
				return err == nil
			}, 30*time.Second, time.Millisecond, "the first load must come to read the named pipe")
			t.Cleanup(func() { writer.Close() })

			done := make(chan error, 1)
			go func() {
				_, err := ClientConfig(VerifyIdentity, "", "", other.ServerCA, "", "")
				if err == nil && tc.reloaded {
					_, err = ReloadCachedFiles()
				}
				done <- err
			}()
			waited := false
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(30 * time.Second):
				waited = true
				t.Error("the first load of another client's files, and a reload, must not wait on a first load that reads a named pipe")
			}

			_, err = writer.Write(contents)
			require.NoError(t, err)
			require.NoError(t, writer.Close())
			require.NoError(t, <-built, "the first load must take what the named pipe gives")
			if waited {
				t.Logf("what waited on the first load returned: %v", <-done)
			}
		})
	}
}

// TestFirstLoadsShareTheReadOfFilesThatAreNamedPipes checks that a server and
// a client given the same certificate, key and CA files, each a named pipe
// that is written once, as `--grpc-key` and `--tablet-grpc-key` can be, both
// load, whichever loads first, in a process that does not reload its files:
// the second load shares the first one's read of each pipe, as Vitess shared
// the load of each path before these files could be reloaded, rather than wait
// on a pipe for good.
func TestFirstLoadsShareTheReadOfFilesThatAreNamedPipes(t *testing.T) {
	loadServer := func(cert, key, ca string) error {
		_, err := ServerConfig(cert, key, ca, "", "")
		return err
	}
	loadClient := func(cert, key, ca string) error {
		_, err := ClientConfig(VerifyIdentity, cert, key, ca, "", "")
		return err
	}
	for _, tc := range []struct {
		name          string
		first, second func(cert, key, ca string) error
	}{
		{name: "the server first", first: loadServer, second: loadClient},
		{name: "the client first", first: loadClient, second: loadServer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetFilesReloadedForTest(t, false)
			ResetCachedFilesForTest(t)
			certs := tlstest.CreateClientServerCertPairs(t.TempDir())
			live := t.TempDir()
			cert, key, ca := path.Join(live, "cert.pem"), path.Join(live, "key.pem"), path.Join(live, "ca.pem")
			written := map[string]chan error{}
			for _, file := range []struct{ path, from string }{
				{cert, certs.ServerCert},
				{key, certs.ServerKey},
				{ca, certs.ServerCA},
			} {
				contents, err := os.ReadFile(file.from)
				require.NoError(t, err)
				require.NoError(t, syscall.Mkfifo(file.path, 0o600))
				done := make(chan error, 1)
				written[file.path] = done
				go func() {
					w, err := os.OpenFile(file.path, os.O_WRONLY, 0)
					if err != nil {
						done <- err
						return
					}
					_, err = w.Write(contents)
					if closeErr := w.Close(); err == nil {
						err = closeErr
					}
					done <- err
				}()
			}

			require.NoError(t, tc.first(cert, key, ca), "the first load must take what the named pipes give")
			for pipe, done := range written {
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(30 * time.Second):
					require.Failf(t, "the first load must read every named pipe", "nothing read %s", pipe)
				}
			}
			require.NoError(t, returnsWithin(t, func() error { return tc.second(cert, key, ca) }, cert, key, ca),
				"the second load must share the first one's reads of the named pipes")
		})
	}
}

// TestReloadCachedFilesRefusesANamedPipe checks that ReloadCachedFiles refuses
// a CA or CRL file that is a named pipe rather than open it: opening one whose
// one-shot writer has exited waits for another writer, and would hold
// reloadMu, and with it every reload and first load of a client, for good. The
// configs keep what they loaded at startup.
func TestReloadCachedFilesRefusesANamedPipe(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	files.install(certs)
	_, err := files.clientConfig(certs.ServerName)
	require.NoError(t, err)

	replaceWithNamedPipe(t, files.ca)
	err = returnsWithin(t, func() error { _, err := ReloadCachedFiles(); return err }, files.ca)
	require.ErrorContains(t, err, files.ca+" is a named pipe, not a regular file", "a reload must refuse a CA file that is a named pipe, naming it")
	config, err := files.clientConfig(certs.ServerName)
	require.NoError(t, err)
	res := handshake(t, serverRequiringClientsOf(t, certs), config)
	require.NoError(t, res.clientErr, "the client must keep the CA it loaded")

	require.NoError(t, os.Remove(files.ca))
	copyFile(t, files.ca, certs.ServerCA)
	replaceWithNamedPipe(t, files.crl)
	err = returnsWithin(t, func() error { _, err := ReloadCachedFiles(); return err }, files.crl)
	require.ErrorContains(t, err, files.crl+" is a named pipe, not a regular file", "a reload must refuse a CRL file that is a named pipe, naming it")
}

// TestReloadCachedFilesDoesNotWaitOnAConfigReadingANamedPipe checks that a
// config built from a CRL file that is a named pipe waits on its read with no
// lock held, so that a reload after the pipe is replaced with a regular file
// does not wait for that read, holding reloadMu meanwhile, and that the config
// takes what the pipe gives once a writer comes, as it did before reloads.
func TestReloadCachedFilesDoesNotWaitOnAConfigReadingANamedPipe(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	files.install(certs)
	_, err := files.clientConfig(certs.ServerName)
	require.NoError(t, err)
	crl, err := os.ReadFile(certs.ServerCRL)
	require.NoError(t, err)

	replaceWithNamedPipe(t, files.crl)
	built := make(chan error, 1)
	go func() {
		_, err := files.clientConfig(certs.ServerName)
		built <- err
	}()
	// Opening the pipe to write succeeds once the config opened it to read,
	// and the config's read then waits for what is written.
	var writer *os.File
	require.Eventually(t, func() bool {
		writer, err = os.OpenFile(files.crl, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		return err == nil
	}, 30*time.Second, time.Millisecond, "the config must come to read the named pipe")
	t.Cleanup(func() {
		writer.Close()
		if err := <-built; err != nil {
			t.Logf("the config that waited on the named pipe returned: %v", err)
		}
	})

	require.NoError(t, os.Remove(files.crl))
	copyFile(t, files.crl, certs.ServerCRL)
	reloaded := make(chan error, 1)
	go func() {
		_, err := ReloadCachedFiles()
		reloaded <- err
	}()
	select {
	case err := <-reloaded:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Error("a reload must not wait on a config that reads a named pipe")
		writer.Close()
		t.Logf("the reload returned once the config's read ended: %v", <-reloaded)
	}

	_, err = writer.Write(crl)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	err = <-built
	built <- nil // for the cleanup, which waits on built, before require can end the test
	require.NoError(t, err, "a config must take what a named pipe gives once a writer comes")
}
