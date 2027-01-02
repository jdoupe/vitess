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

package servenv

import (
	"crypto/tls"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"vitess.io/vitess/go/vt/tlstest"
	"vitess.io/vitess/go/vt/vttls"
)

// TestTLSReloaderStartOnProcessSignals checks that a server's TLS files
// are reloaded on the process's SIGHUPs only with
// --tls-reload-on-sighup, so that a SIGHUP sent to reload the table
// ACLs, for one, leaves them as they were loaded.
func TestTLSReloaderStartOnProcessSignals(t *testing.T) {
	// Stands for the process's other handlers of SIGHUP, which keep it
	// from terminating the process.
	sighups := make(chan os.Signal, 1)
	signal.Notify(sighups, syscall.SIGHUP)
	t.Cleanup(func() { signal.Stop(sighups) })
	sighup := func() {
		require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGHUP))
		select {
		case <-sighups:
		case <-time.After(30 * time.Second):
			require.FailNow(t, "the SIGHUP must have been delivered")
		}
	}

	oldCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	newCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := liveTLSFiles(t)
	installTLSFiles(t, files, oldCerts)

	var ignoring, reloading configSink
	ignorer, err := NewTLSReloader(t.Name()+"-ignoring", files, tls.VersionTLS12, ignoring.store)
	require.NoError(t, err)
	ignorer.StartOnProcessSignals(false, 0)
	t.Cleanup(ignorer.Stop)
	reloader, err := NewTLSReloader(t.Name()+"-reloading", files, tls.VersionTLS12, reloading.store)
	require.NoError(t, err)
	reloader.StartOnProcessSignals(true, 0)
	t.Cleanup(reloader.Stop)

	installTLSFiles(t, files, newCerts)
	sighup()
	assert.Eventually(t, func() bool {
		return reloading.count() == 2
	}, 30*time.Second, 10*time.Millisecond, "a SIGHUP must reload the files with --tls-reload-on-sighup")
	require.Equal(t, readCert(t, newCerts.ServerCert).Raw, reloading.leaf())
	require.Equal(t, 1, ignoring.count(), "a SIGHUP must not reload the files without --tls-reload-on-sighup")
	require.Equal(t, readCert(t, oldCerts.ServerCert).Raw, ignoring.leaf())
}

// replaceWithNamedPipe replaces the file at path with a named pipe that no
// process writes to, as one whose one-shot writer has exited is.
func replaceWithNamedPipe(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.Remove(path))
	require.NoError(t, syscall.Mkfifo(path, 0o600))
}

// returnsWithin runs reload, which may read the named pipe pipe, and returns
// its error, failing the test if it does not return within 30 seconds. It then
// releases the reads that reload waits on, one by one, so that a reload left
// waiting on the pipe does not hold up the tests after this one.
func returnsWithin(t *testing.T, pipe string, reload func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- reload() }()
	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
		t.Errorf("a reload must not wait on the named pipe %s", pipe)
	}
	for {
		// Opening a named pipe to write without waiting succeeds only while
		// a reader waits on it, and closing it ends that reader's read.
		if w, err := os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// TestTLSReloaderRefusesANamedPipe checks that a reload of a process that
// reloads its files, of every file or of the CRL alone, refuses a file that is
// a named pipe rather than open it: opening one whose one-shot writer has
// exited waits for another writer, and would hold up that reload, every reload
// after it, and Stop, for good.
func TestTLSReloaderRefusesANamedPipe(t *testing.T) {
	vttls.SetFilesReloadedForTest(t, true)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := liveTLSFiles(t)
	installTLSFiles(t, files, certs)
	var sink configSink
	reloader, err := NewTLSReloader(t.Name(), files, tls.VersionTLS12, sink.store)
	require.NoError(t, err)

	replaceWithNamedPipe(t, files.Key)
	err = returnsWithin(t, files.Key, func() error { return reloader.Reload(false) })
	require.ErrorContains(t, err, files.Key+" is a named pipe, not a regular file", "a reload must refuse a key file that is a named pipe, naming it")

	require.NoError(t, os.Remove(files.Key))
	copyFile(t, files.Key, certs.ServerKey)
	replaceWithNamedPipe(t, files.CRL)
	configs := sink.count()
	err = returnsWithin(t, files.CRL, reloader.ReloadCRL)
	require.ErrorContains(t, err, files.CRL+" is a named pipe, not a regular file", "a CRL-only reload must refuse a CRL file that is a named pipe, naming it")
	require.Equal(t, configs, sink.count(), "a CRL-only reload that refuses the CRL file must keep the config in use")
}

// TestTLSReloaderTakesANamedPipeAsBeforeWithoutTheFlags checks that the
// SIGHUP of a process that does not reload its files, which reloads the CRL
// alone, takes a CRL file that is a named pipe as Vitess did before reloads:
// it reads it once, and applies what a writer that serves it once gives. It
// also checks that Stop does not wait for such a reload that waits on the
// pipe, which nothing waited for before reloads.
func TestTLSReloaderTakesANamedPipeAsBeforeWithoutTheFlags(t *testing.T) {
	vttls.SetFilesReloadedForTest(t, false)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := liveTLSFiles(t)
	installTLSFiles(t, files, certs)
	crl, err := os.ReadFile(certs.ClientCRL)
	require.NoError(t, err)
	var sink configSink
	reloader, err := NewTLSReloader(t.Name(), files, tls.VersionTLS12, sink.store)
	require.NoError(t, err)

	replaceWithNamedPipe(t, files.CRL)
	written := make(chan error, 1)
	go func() {
		w, err := os.OpenFile(files.CRL, os.O_WRONLY, 0)
		if err != nil {
			written <- err
			return
		}
		_, err = w.Write(crl)
		written <- errors.Join(err, w.Close())
	}()
	configs := sink.count()
	require.NoError(t, returnsWithin(t, files.CRL, reloader.ReloadCRL), "the CRL-only reload of a process that does not reload its files must take a CRL file that is a named pipe")
	require.NoError(t, <-written)
	require.Equal(t, configs+1, sink.count(), "the CRL-only reload must apply what the named pipe gave")

	// A SIGHUP whose reload waits on the pipe, which a writer holds open
	// without writing, does not hold up Stop.
	signals := make(chan os.Signal, 1)
	reloader.Start(t.Context(), signals, false, 0)
	signals <- syscall.SIGHUP
	var writer *os.File
	require.Eventually(t, func() bool {
		// Opening a named pipe to write without waiting succeeds once a
		// reader waits on it.
		writer, err = os.OpenFile(files.CRL, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		return err == nil
	}, 30*time.Second, time.Millisecond, "the reload must come to read the named pipe")
	t.Cleanup(func() { writer.Close() })
	stopped := make(chan struct{})
	go func() {
		reloader.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(30 * time.Second):
		t.Error("Stop must not wait for a reload that waits on a named pipe")
		writer.Close()
		<-stopped
	}
}
