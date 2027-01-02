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
	"bytes"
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

// TestStartClientTLSReload checks that with --tls-reload-on-sighup, a
// binary reloads its clients' files on the process's SIGHUPs from
// startup on, and reports each reload in the metrics of the clients.
func TestStartClientTLSReload(t *testing.T) {
	isolateOnTermSyncHooks(t)
	oldCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	newCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newClientFiles(t)
	files.install(oldCerts)
	require.Equal(t, readCert(t, oldCerts.ClientCert).Raw, files.clientCert())

	// startClientTLSReload records whether the process reloads its TLS files,
	// which the tests after this one must not inherit.
	vttls.SetFilesReloadedForTest(t, false)
	startClientTLSReload(true, 0)
	require.True(t, vttls.FilesReloaded(), "a process that reloads its TLS files on SIGHUP must keep the last CRL of an issuer")

	tlsReloadSuccessTimestamp.Set(clientTLSReloadName, 0)
	files.install(newCerts)
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGHUP))
	newCert := readCert(t, newCerts.ClientCert).Raw
	assert.Eventually(t, func() bool {
		return bytes.Equal(newCert, files.clientCert()) && tlsReloadSuccessTimestamp.Counts()[clientTLSReloadName] > 0
	}, 30*time.Second, 10*time.Millisecond, "SIGHUP must reload the client's files, and the reload be reported")

	// A key that no longer matches its certificate fails the reload,
	// which is counted, and the client keeps its files.
	errorsBefore := tlsReloadErrors.Counts()[clientTLSReloadName]
	copyFile(t, files.key, oldCerts.ClientKey)
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGHUP))
	assert.Eventually(t, func() bool {
		return tlsReloadErrors.Counts()[clientTLSReloadName] > errorsBefore
	}, 30*time.Second, 10*time.Millisecond, "a failed reload must be counted")
	require.Equal(t, newCert, files.clientCert())
}

// TestStartClientTLSReloadLeavesSIGHUPAloneByDefault checks that
// without --tls-reload-on-sighup, a SIGHUP, such as one sent to reload
// the table ACLs, leaves the clients' files as they were loaded.
func TestStartClientTLSReloadLeavesSIGHUPAloneByDefault(t *testing.T) {
	// Stands for the process's other handlers of SIGHUP, which keep it
	// from terminating the process.
	sighups := make(chan os.Signal, 1)
	signal.Notify(sighups, syscall.SIGHUP)
	t.Cleanup(func() { signal.Stop(sighups) })

	oldCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	newCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newClientFiles(t)
	files.install(oldCerts)
	oldCert := readCert(t, oldCerts.ClientCert).Raw
	require.Equal(t, oldCert, files.clientCert())

	// startClientTLSReload records whether the process reloads its TLS files,
	// which the tests after this one must not inherit.
	vttls.SetFilesReloadedForTest(t, false)
	startClientTLSReload(false, 0)
	require.False(t, vttls.FilesReloaded(), "a process that does not reload its TLS files must take its CRL files as they are")

	files.install(newCerts)
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGHUP))
	select {
	case <-sighups:
	case <-time.After(30 * time.Second):
		require.FailNow(t, "the SIGHUP must have been delivered for this test to be meaningful")
	}
	assert.Never(t, func() bool {
		return !bytes.Equal(oldCert, files.clientCert())
	}, time.Second, 10*time.Millisecond, "a SIGHUP must not reload the clients' files without --tls-reload-on-sighup")
}
