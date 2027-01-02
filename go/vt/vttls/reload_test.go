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
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"vitess.io/vitess/go/vt/log"
	"vitess.io/vitess/go/vt/log/logtest"
	"vitess.io/vitess/go/vt/proto/vtrpc"
	"vitess.io/vitess/go/vt/tlstest"
	"vitess.io/vitess/go/vt/vterrors"
)

func copyFile(t *testing.T, dst, src string) {
	t.Helper()
	b, err := os.ReadFile(src)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(dst, b, 0o600))
}

// liveClientFiles are the files of a TLS client, installed in turn
// from unrelated sets of certificates, as a rotation replaces them.
type liveClientFiles struct {
	t                  *testing.T
	cert, key, ca, crl string
}

func newLiveClientFiles(t *testing.T) liveClientFiles {
	live := t.TempDir()
	return liveClientFiles{t: t, cert: path.Join(live, "cert.pem"), key: path.Join(live, "key.pem"), ca: path.Join(live, "ca.pem"), crl: path.Join(live, "crl.pem")}
}

func (f liveClientFiles) install(certs tlstest.ClientServerKeyPairs) {
	copyFile(f.t, f.cert, certs.ClientCert)
	copyFile(f.t, f.key, certs.ClientKey)
	copyFile(f.t, f.ca, certs.ServerCA)
	copyFile(f.t, f.crl, certs.ServerCRL)
}

func (f liveClientFiles) clientConfig(serverName string) (*tls.Config, error) {
	return ClientConfig(VerifyIdentity, f.cert, f.key, f.ca, f.crl, serverName)
}

// serverRequiringClientsOf returns the config of the server of certs,
// requiring a client certificate that the client CA of certs issued.
func serverRequiringClientsOf(t *testing.T, certs tlstest.ClientServerKeyPairs) *tls.Config {
	config, err := ServerConfig(certs.ServerCert, certs.ServerKey, certs.ClientCA, "", "")
	require.NoError(t, err)
	return config
}

// TestReloadCachedFiles checks, through real handshakes, that the
// configs ClientConfig builds keep the certificate, key and CA they
// loaded until ReloadCachedFiles reads the files again, and then use
// what the files hold.
func TestReloadCachedFiles(t *testing.T) {
	ResetCachedFilesForTest(t)
	oldCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	newCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	client := func(certs tlstest.ClientServerKeyPairs) *tls.Config {
		config, err := files.clientConfig(certs.ServerName)
		require.NoError(t, err)
		return config
	}

	files.install(oldCerts)
	res := handshake(t, serverRequiringClientsOf(t, oldCerts), client(oldCerts))
	require.NoError(t, res.clientErr)
	require.NoError(t, res.serverErr)

	files.install(newCerts)
	res = handshake(t, serverRequiringClientsOf(t, newCerts), client(newCerts))
	require.Error(t, res.clientErr, "ClientConfig must keep the CA it loaded until the files are reloaded")

	generation := CachedFilesGeneration()
	changed, err := ReloadCachedFiles()
	require.NoError(t, err)
	require.True(t, changed)
	require.NotEqual(t, generation, CachedFilesGeneration())
	res = handshake(t, serverRequiringClientsOf(t, newCerts), client(newCerts))
	require.NoError(t, res.clientErr, "the client must trust the new CA")
	require.NoError(t, res.serverErr, "the client must present the new certificate")

	generation = CachedFilesGeneration()
	changed, err = ReloadCachedFiles()
	require.NoError(t, err)
	require.False(t, changed, "files that did not change must not count as changed")
	require.Equal(t, generation, CachedFilesGeneration())

	// ClientConfig reads the CRL on every call, but a change to it
	// must still count, for the gRPC credentials built before it.
	copyFile(t, files.crl, newCerts.CombinedCRL)
	changed, err = ReloadCachedFiles()
	require.NoError(t, err)
	require.True(t, changed, "a changed CRL must count as changed")
}

// TestReloadCachedFilesKeepsAConfigWhole checks that when one file of
// a client config fails to load, as a certificate replaced before its
// key does, the reload keeps every file of that config as it was,
// including the CA that did load, and reports the error.
func TestReloadCachedFilesKeepsAConfigWhole(t *testing.T) {
	ResetCachedFilesForTest(t)
	oldCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	newCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	files.install(oldCerts)
	_, err := files.clientConfig(oldCerts.ServerName)
	require.NoError(t, err)

	copyFile(t, files.ca, newCerts.ServerCA)
	copyFile(t, files.cert, newCerts.ClientCert)
	generation := CachedFilesGeneration()
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, files.key)

	config, err := files.clientConfig(oldCerts.ServerName)
	require.NoError(t, err)
	res := handshake(t, serverRequiringClientsOf(t, oldCerts), config)
	require.NoError(t, res.clientErr, "the client must keep the CA it loaded with the key pair it kept")
	require.NoError(t, res.serverErr, "the client must keep presenting the certificate whose key it has")

	copyFile(t, files.key, newCerts.ClientKey)
	_, err = ReloadCachedFiles()
	require.NoError(t, err)
	require.NotEqual(t, generation, CachedFilesGeneration())
	config, err = files.clientConfig(newCerts.ServerName)
	require.NoError(t, err)
	res = handshake(t, serverRequiringClientsOf(t, newCerts), config)
	require.NoError(t, res.clientErr)
	require.NoError(t, res.serverErr)
}

// TestClientConfigFailsOnABrokenCRL checks that a client's CRL file
// that cannot be used, as one truncated by the run that writes it,
// fails ClientConfig rather than letting a server that the CRL may
// revoke through, and that ReloadCachedFiles reports it without
// counting it as a change, so that the gRPC credentials built before
// keep the CRLs they were built with.
func TestClientConfigFailsOnABrokenCRL(t *testing.T) {
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	files.install(certs)
	_, err := files.clientConfig(certs.ServerName)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(files.crl, nil, 0o600))
	_, err = files.clientConfig(certs.ServerName)
	require.Error(t, err, "a client must not connect while its CRL file cannot be used")

	generation := CachedFilesGeneration()
	changed, err := ReloadCachedFiles()
	require.ErrorContains(t, err, files.crl)
	require.False(t, changed)
	require.Equal(t, generation, CachedFilesGeneration(), "the gRPC credentials must not be rebuilt from a CRL that cannot be used")

	copyFile(t, files.crl, certs.ServerCRL)
	_, err = files.clientConfig(certs.ServerName)
	require.NoError(t, err)
}

// TestClientConfigRecoversFromAFailedFirstLoad checks that a client
// whose files are missing on first use, as a secret mounted late is,
// loads them once they appear, rather than failing until a restart.
func TestClientConfigRecoversFromAFailedFirstLoad(t *testing.T) {
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	copyFile(t, files.cert, certs.ClientCert)
	copyFile(t, files.key, certs.ClientKey)
	copyFile(t, files.crl, certs.ServerCRL)

	_, err := files.clientConfig(certs.ServerName)
	require.Equal(t, vtrpc.Code_NOT_FOUND, vterrors.Code(err))
	_, err = ReloadCachedFiles()
	require.NoError(t, err)

	copyFile(t, files.ca, certs.ServerCA)
	_, err = ReloadCachedFiles()
	require.NoError(t, err)
	config, err := files.clientConfig(certs.ServerName)
	require.NoError(t, err)
	server, err := ServerConfig(certs.ServerCert, certs.ServerKey, "", "", "")
	require.NoError(t, err)
	res := handshake(t, server, config)
	require.NoError(t, res.clientErr)
	require.NoError(t, res.serverErr)
}

// TestClientConfigReadsItsFilesOnceOnFirstLoad checks that the first load of a
// configuration reads each of its files once, as Vitess read them before they
// could be reloaded. A deployment can hand a client a file that holds what it
// has only for the reading, a key from `--tablet-grpc-key <(vault kv get
// -field=key secret/tls)`, and the load has to build a configuration out of it:
// read a second time, that file holds nothing, and two reads of it agree on
// nothing.
func TestClientConfigReadsItsFilesOnceOnFirstLoad(t *testing.T) {
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	files.install(certs)

	var keyReads int
	t.Cleanup(func() { readFile = readTLSFile })
	readFile = func(name string, regularOnly bool) ([]byte, error) {
		if name == files.key {
			keyReads++
			if keyReads > 1 {
				// The key has given what it held, as a key from a pipe has
				// once it has been read.
				return nil, nil
			}
		}
		return readTLSFile(name, regularOnly)
	}

	config, err := files.clientConfig(certs.ServerName)
	require.NoError(t, err, "a key that holds what it has only for the reading must still load")
	require.Equal(t, 1, keyReads, "the first load must read the key once")
	res := handshake(t, serverRequiringClientsOf(t, certs), config)
	require.NoError(t, res.clientErr)
	require.NoError(t, res.serverErr, "the certificate and the key the client loaded must belong together")

	// A reload cannot read that key again, whatever it does: it reports it and
	// leaves the configuration as the load built it. That is what a file that
	// gives its contents once costs a process that turns reloading on.
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, files.key)
	config, err = files.clientConfig(certs.ServerName)
	require.NoError(t, err)
	res = handshake(t, serverRequiringClientsOf(t, certs), config)
	require.NoError(t, res.clientErr)
	require.NoError(t, res.serverErr, "the failed reload must have left the client's own files alone")
}

// TestReloadCachedFilesCountsACRLThatOnlyClientConfigRead checks that a
// CRL change that ClientConfig reads before ReloadCachedFiles does
// still counts as a change on the next reload, whichever way the file
// changes, so that the gRPC credentials built before it, or from it,
// are built again.
func TestReloadCachedFilesCountsACRLThatOnlyClientConfigRead(t *testing.T) {
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	files.install(certs)
	_, err := files.clientConfig(certs.ServerName)
	require.NoError(t, err)

	for _, crl := range []string{certs.CombinedCRL, certs.ServerCRL} {
		copyFile(t, files.crl, crl)
		_, err = files.clientConfig(certs.ServerName)
		require.NoError(t, err)

		generation := CachedFilesGeneration()
		changed, err := ReloadCachedFiles()
		require.NoError(t, err)
		require.True(t, changed, "a CRL that a config was built from before the reload must count as changed")
		require.NotEqual(t, generation, CachedFilesGeneration())
	}

	// A config built from contents that change back before the reload
	// is built again as well.
	copyFile(t, files.crl, certs.CombinedCRL)
	_, err = files.clientConfig(certs.ServerName)
	require.NoError(t, err)
	copyFile(t, files.crl, certs.ServerCRL)
	changed, err := ReloadCachedFiles()
	require.NoError(t, err)
	require.True(t, changed, "a config built from contents the reload did not see must be built again")
}

// TestReloadCachedFilesValidatesCRLsUnderTheirCA checks that a CRL that
// parses, but that the CA of its configuration does not validate, is
// reported by ReloadCachedFiles rather than counted as a change.
func TestReloadCachedFilesValidatesCRLsUnderTheirCA(t *testing.T) {
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	files.install(certs)
	_, err := files.clientConfig(certs.ServerName)
	require.NoError(t, err)

	// A CRL without an authority key identifier, as openssl ca writes
	// by default, under the configured CA's name but signed by another
	// key.
	serverCA := loadOneCert(t, certs.ServerCA)
	other, otherKey := selfSignedCA(t, 1, "", serverCA.RawSubject)
	copyFile(t, files.crl, crlFile(t, crlWithoutExtensions(t, other, otherKey)))
	_, err = files.clientConfig(certs.ServerName)
	require.Error(t, err, "the CA must not validate the CRL for this test to be meaningful")

	generation := CachedFilesGeneration()
	changed, err := ReloadCachedFiles()
	require.ErrorContains(t, err, files.crl)
	require.False(t, changed)
	require.Equal(t, generation, CachedFilesGeneration(), "the gRPC credentials must not be rebuilt from a CRL that its CA does not validate")
}

// changeFilesOnRead has readFile call change each time it has read the
// file at path.
func changeFilesOnRead(t *testing.T, path string, change func()) {
	t.Cleanup(func() { readFile = readTLSFile })
	readFile = func(name string, regularOnly bool) ([]byte, error) {
		b, err := readTLSFile(name, regularOnly)
		if name == path {
			change()
		}
		return b, err
	}
}

// TestReloadCachedFilesReadsAConfigConsistently checks that a rotation
// that replaces the files of a config while ReloadCachedFiles reads
// them, as a Kubernetes secret update can, is loaded whole, rather than
// as the old key pair with the new CA.
func TestReloadCachedFilesReadsAConfigConsistently(t *testing.T) {
	ResetCachedFilesForTest(t)
	oldCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	newCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	files.install(oldCerts)
	_, err := files.clientConfig(oldCerts.ServerName)
	require.NoError(t, err)

	// The rotation lands between the reads of the key and the CA.
	rotated := false
	changeFilesOnRead(t, files.key, func() {
		if !rotated {
			rotated = true
			files.install(newCerts)
		}
	})
	changed, err := ReloadCachedFiles()
	require.NoError(t, err)
	require.True(t, rotated, "the files must have changed during the reload for this test to be meaningful")
	require.True(t, changed)

	config, err := files.clientConfig(newCerts.ServerName)
	require.NoError(t, err)
	res := handshake(t, serverRequiringClientsOf(t, newCerts), config)
	require.NoError(t, res.clientErr, "the client must trust the new CA")
	require.NoError(t, res.serverErr, "the client must present the new certificate along with the new CA")
}

// reloadDuringRead has readFile, on its read number nth of the file at
// path, call rotate and start a ReloadCachedFiles. When the load that reads
// the file holds reloadMu by then, the reload waits for it, and runs once the
// load lets reloadMu go. Otherwise the read waits for the reload to finish,
// as a reload that does not wait for the load does. It returns a function
// that waits for the reload to finish.
func reloadDuringRead(t *testing.T, path string, nth int32, rotate func()) (wait func()) {
	var (
		reads     atomic.Int32
		reloadErr error
	)
	done := make(chan struct{})
	t.Cleanup(func() { readFile = readTLSFile })
	readFile = func(name string, regularOnly bool) ([]byte, error) {
		b, err := readTLSFile(name, regularOnly)
		if name == path && reads.Add(1) == nth {
			rotate()
			// Nothing but the load takes reloadMu while the test runs.
			held := !reloadMu.TryLock()
			if !held {
				reloadMu.Unlock()
			}
			go func() {
				defer close(done)
				_, reloadErr = ReloadCachedFiles()
			}()
			if !held {
				select {
				case <-done:
				case <-time.After(30 * time.Second):
					t.Errorf("the reload must not wait for the read that started it")
				}
			}
		}
		return b, err
	}
	return func() {
		select {
		case <-done:
			require.NoError(t, reloadErr)
		case <-time.After(30 * time.Second):
			require.Fail(t, "the reload did not finish")
		}
	}
}

// TestReloadCachedFilesDoesNotPassByAFirstLoad checks that a reload
// that runs while a client's files are read for the first time, after
// a rotation that lands while they are read, loads the rotated files: it
// must not skip the files that are not cached yet and leave the first
// load to cache what they held before the rotation.
func TestReloadCachedFilesDoesNotPassByAFirstLoad(t *testing.T) {
	ResetCachedFilesForTest(t)
	oldCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	newCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	files.install(oldCerts)

	// The rotation and the reload land after the first load's one read of the
	// CA, before it caches what it read.
	wait := reloadDuringRead(t, files.ca, 1, func() { files.install(newCerts) })
	_, err := files.clientConfig(oldCerts.ServerName)
	require.NoError(t, err)
	wait()

	config, err := files.clientConfig(newCerts.ServerName)
	require.NoError(t, err)
	res := handshake(t, serverRequiringClientsOf(t, newCerts), config)
	require.NoError(t, res.clientErr, "the client must trust the new CA after the reload")
	require.NoError(t, res.serverErr, "the client must present the new certificate after the reload")
}

// TestReloadCachedFilesDoesNotPassByAFirstCRLRead checks that a reload
// that runs while a CRL file is read for the first time, after it
// changed, counts the change: it must not skip the file that is not
// watched yet and leave the gRPC credentials built from what it held
// before. Only a process that reloads its files runs reloads.
func TestReloadCachedFilesDoesNotPassByAFirstCRLRead(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	files := newLiveClientFiles(t)
	files.install(certs)

	generation := CachedFilesGeneration()
	wait := reloadDuringRead(t, files.crl, 1, func() { copyFile(t, files.crl, certs.CombinedCRL) })
	_, err := files.clientConfig(certs.ServerName)
	require.NoError(t, err)
	wait()
	require.NotEqual(t, generation, CachedFilesGeneration(), "the reload must count the CRL change that a config was built before")
}

// TestClientConfigDoesNotKeepAnOlderCRLThanOneAlreadyRead checks that when
// the CRL file is replaced while one ClientConfig call reads it, and a
// second call reads the new file, the CRL kept for a file that no longer
// holds one of that CA is the newer one.
func TestClientConfigDoesNotKeepAnOlderCRLThanOneAlreadyRead(t *testing.T) {
	// Only a process that reloads its TLS files keeps the last CRL of an issuer.
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	root := t.TempDir()
	file := func(name string) string { return path.Join(root, name) }
	tlstest.CreateCA(root)
	tlstest.CreateSignedCert(root, "ca", "02", "server", "server.example.com")
	tlstest.CreateCRL(root, "ca")
	crl := file("live-crl.pem")
	copyFile(t, crl, file("ca-crl.pem"))
	tlstest.RevokeCertAndRegenerateCRL(root, "ca", "server")

	server, err := ServerConfig(file("server-cert.pem"), file("server-key.pem"), "", "", "")
	require.NoError(t, err)
	clientConfig := func() (*tls.Config, error) {
		return ClientConfig(VerifyIdentity, "", "", file("ca-cert.pem"), crl, "server.example.com")
	}
	_, err = clientConfig()
	require.NoError(t, err)

	// The revoking CRL lands after the next call has read the older one, and
	// another call reads it. When the slower call holds the lock of the CRL
	// file by then, the other call waits for it. Otherwise the slower call
	// waits for the other one to finish, as it would if the other call did not
	// wait for it.
	var (
		reads    atomic.Int32
		newerErr error
	)
	done := make(chan struct{})
	t.Cleanup(func() { readFile = readTLSFile })
	readFile = func(name string, regularOnly bool) ([]byte, error) {
		b, err := readTLSFile(name, regularOnly)
		if name == crl && reads.Add(1) == 1 {
			copyFile(t, crl, file("ca-crl.pem"))
			// Nothing but the slower call takes the lock while the test runs.
			lock := clientCRLLock(crlWatch{crl: crl, files: clientFilesKey{ca: file("ca-cert.pem")}})
			held := !lock.TryLock()
			if !held {
				lock.Unlock()
			}
			go func() {
				defer close(done)
				_, newerErr = clientConfig()
			}()
			if !held {
				select {
				case <-done:
				case <-time.After(30 * time.Second):
					t.Errorf("the second ClientConfig must not wait for the read that started it")
				}
			}
		}
		return b, err
	}
	_, err = clientConfig()
	require.NoError(t, err)
	select {
	case <-done:
		require.NoError(t, newerErr)
	case <-time.After(30 * time.Second):
		require.Fail(t, "the second ClientConfig did not finish")
	}

	// A CRL file with another CA's CRL alone leaves the kept one in force.
	other := tlstest.CreateClientServerCertPairs(t.TempDir())
	copyFile(t, crl, other.ServerCRL)
	config, err := clientConfig()
	require.NoError(t, err)
	res := handshake(t, server, config)
	require.ErrorContains(t, res.clientErr, "Certificate revoked")
}

// TestClientConfigDelayedSinceItLoadedTheCAKeepsTheCRLOfACAAddedSince checks
// that a ClientConfig call that loaded the CA file before a second CA was added
// to it, and reads the CRL file only after other calls have read that CA's CRL,
// does not drop that CRL.
func TestClientConfigDelayedSinceItLoadedTheCAKeepsTheCRLOfACAAddedSince(t *testing.T) {
	// Only a process that reloads its TLS files keeps the last CRL of an issuer.
	SetFilesReloadedForTest(t, true)
	newCA := func() (dir string) {
		dir = t.TempDir()
		tlstest.CreateCA(dir)
		tlstest.CreateSignedCert(dir, "ca", "02", "server", "server.example.com")
		tlstest.CreateCRL(dir, "ca")
		return dir
	}
	first, second := newCA(), newCA()
	tlstest.RevokeCertAndRegenerateCRL(second, "ca", "server")

	root := t.TempDir()
	ca, crl := path.Join(root, "ca.pem"), path.Join(root, "crl.pem")
	copyFile(t, ca, path.Join(first, "ca-cert.pem"))
	copyFile(t, crl, path.Join(first, "ca-crl.pem"))

	// The reload below would report the files of earlier tests, which are gone.
	ResetCachedFilesForTest(t)
	k := clientFilesKey{ca: ca}
	stale, err := loadClientFiles(k)
	require.NoError(t, err)

	// The second CA is added to the CA file, with its CRL, and a client is
	// built from both.
	writeConcatenated(t, ca, path.Join(first, "ca-cert.pem"), path.Join(second, "ca-cert.pem"))
	writeConcatenated(t, crl, path.Join(first, "ca-crl.pem"), path.Join(second, "ca-crl.pem"))
	_, err = ReloadCachedFiles()
	require.NoError(t, err)
	clientConfig := func() (*tls.Config, error) {
		return ClientConfig(VerifyIdentity, "", "", ca, crl, "server.example.com")
	}
	_, err = clientConfig()
	require.NoError(t, err)

	// The CRL file loses the second CA's CRL, and only then does the delayed
	// call, which loaded the CA file before that CA was in it, read it.
	copyFile(t, crl, path.Join(first, "ca-crl.pem"))
	_, _, err = loadClientCRL(crlWatch{crl: crl, files: k}, stale, false)
	require.NoError(t, err)

	server, err := ServerConfig(path.Join(second, "server-cert.pem"), path.Join(second, "server-key.pem"), "", "", "")
	require.NoError(t, err)
	config, err := clientConfig()
	require.NoError(t, err)
	res := handshake(t, server, config)
	require.ErrorContains(t, res.clientErr, "Certificate revoked")
}

// writeConcatenated writes to dst the contents of the files srcs, in order.
func writeConcatenated(t *testing.T, dst string, srcs ...string) {
	t.Helper()
	var contents []byte
	for _, src := range srcs {
		b, err := os.ReadFile(src)
		require.NoError(t, err)
		contents = append(contents, b...)
	}
	require.NoError(t, os.WriteFile(dst, contents, 0o600))
}

// TestReloadCachedFilesKeepsAConfigWhoseFilesKeepChanging checks that a
// config whose files change on every read keeps what it loaded before,
// and that ReloadCachedFiles reports it.
func TestReloadCachedFilesKeepsAConfigWhoseFilesKeepChanging(t *testing.T) {
	ResetCachedFilesForTest(t)
	oldCerts := tlstest.CreateClientServerCertPairs(t.TempDir())
	certSets := []tlstest.ClientServerKeyPairs{tlstest.CreateClientServerCertPairs(t.TempDir()), tlstest.CreateClientServerCertPairs(t.TempDir())}
	files := newLiveClientFiles(t)
	files.install(oldCerts)
	_, err := files.clientConfig(oldCerts.ServerName)
	require.NoError(t, err)

	installs := 0
	changeFilesOnRead(t, files.key, func() {
		files.install(certSets[installs%2])
		installs++
	})
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, "kept changing")
	require.ErrorContains(t, err, files.ca)

	config, err := files.clientConfig(oldCerts.ServerName)
	require.NoError(t, err)
	res := handshake(t, serverRequiringClientsOf(t, oldCerts), config)
	require.NoError(t, res.clientErr, "the client must keep the CA it loaded")
	require.NoError(t, res.serverErr, "the client must keep the certificate it loaded")
}

// TestClientConfigKeepsTheLastCRLOnlyWhileFilesAreReloaded checks that a client
// of a process that reloads its TLS files keeps the last CRL of a CA it still
// trusts when its CRL file holds another CA's CRL alone, and that a client of a
// process that does not takes its CRL file as it is, as Vitess did before.
func TestClientConfigKeepsTheLastCRLOnlyWhileFilesAreReloaded(t *testing.T) {
	for _, reloaded := range []bool{true, false} {
		t.Run(fmt.Sprintf("reloaded=%v", reloaded), func(t *testing.T) {
			SetFilesReloadedForTest(t, reloaded)
			ResetCachedFilesForTest(t)
			certs := tlstest.CreateClientServerCertPairs(t.TempDir())
			other := tlstest.CreateClientServerCertPairs(t.TempDir())
			crl := path.Join(t.TempDir(), "crl.pem")
			copyFile(t, crl, certs.ServerCRL)
			revokedServer, err := ServerConfig(certs.RevokedServerCert, certs.RevokedServerKey, "", "", certs.ServerCA)
			require.NoError(t, err)
			handshakeRevoked := func() handshakeResult {
				config, err := ClientConfig(VerifyIdentity, "", "", certs.ServerCA, crl, certs.RevokedServerName)
				require.NoError(t, err)
				return handshake(t, revokedServer, config)
			}
			require.ErrorContains(t, handshakeRevoked().clientErr, "Certificate revoked", "the CRL must revoke the server for this test to be meaningful")

			copyFile(t, crl, other.ServerCRL)
			res := handshakeRevoked()
			if !reloaded {
				require.NoError(t, res.clientErr, "a client of a process that does not reload its files must take the CRL file as it is")
				return
			}
			require.ErrorContains(t, res.clientErr, "Certificate revoked", "a client must keep the last CRL of a CA it still trusts")
		})
	}
}

// TestClientConfigWarnsWhenItsCRLFileLosesTheCRLOfOneOfTwoCAs checks that a
// client warns when its CRL file loses the CRL of one of the CAs it trusts,
// although what it checks, the CRLs of both, stays the same, and that it warns
// once, not on every config it builds while the CRL file stays that way.
func TestClientConfigWarnsWhenItsCRLFileLosesTheCRLOfOneOfTwoCAs(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	live := t.TempDir()
	ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
	serverCA, err := os.ReadFile(certs.ServerCA)
	require.NoError(t, err)
	clientCA, err := os.ReadFile(certs.ClientCA)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(ca, append(serverCA, clientCA...), 0o600))
	copyFile(t, crl, certs.CombinedCRL)

	var warnings atomic.Int32
	warn := log.Warn
	log.Warn = func(string, ...slog.Attr) { warnings.Add(1) }
	t.Cleanup(func() { log.Warn = warn })

	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
	require.NoError(t, err)
	require.Zero(t, warnings.Load(), "a CRL file that holds the CRL of every CA is nothing to warn about")

	copyFile(t, crl, certs.ServerCRL)
	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
	require.NoError(t, err)
	require.EqualValues(t, 1, warnings.Load(), "a CRL file that loses the CRL of one of two CAs must be warned about")
	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
	require.NoError(t, err)
	require.EqualValues(t, 1, warnings.Load(), "a CRL file that stays that way must not be warned about on every config")
}

// TestClientConfigKeepsTheLastCRLOfAnIntermediate checks, through real
// handshakes, that a client whose CA file holds only the root keeps the last
// CRL of the intermediate that issued its server's certificate, which only the
// server's chain holds, when its CRL file holds another CA's CRL alone, both in
// the configs ClientConfig builds before a reload and in those it builds
// after one, and still once its CA file gains the other CA's root, in a config
// built from that CA file before a reload read the CRL file under it. Once the
// CA file loses the root, the CRL is dropped.
func TestClientConfigKeepsTheLastCRLOfAnIntermediate(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	other := tlstest.CreateClientServerCertPairs(t.TempDir())
	root := path.Join(path.Dir(certs.ServerCA), "ca-cert.pem")
	otherRoot := path.Join(path.Dir(other.ServerCA), "ca-cert.pem")
	live := t.TempDir()
	ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
	copyFile(t, ca, root)
	copyFile(t, crl, certs.ServerCRL)
	// The server presents its certificate followed by the intermediate's,
	// which the client needs to build its chain to the root.
	revokedServer, err := ServerConfig(certs.RevokedServerCert, certs.RevokedServerKey, "", "", certs.ServerCA)
	require.NoError(t, err)
	handshakeRevoked := func() handshakeResult {
		config, err := ClientConfig(VerifyIdentity, "", "", ca, crl, certs.RevokedServerName)
		require.NoError(t, err)
		return handshake(t, revokedServer, config)
	}
	require.ErrorContains(t, handshakeRevoked().clientErr, "Certificate revoked", "the intermediate's CRL must revoke the server for this test to be meaningful")
	intermediate := loadOneCert(t, certs.ServerCA).Subject.String()

	copyFile(t, crl, other.ServerCRL)
	require.ErrorContains(t, handshakeRevoked().clientErr, "Certificate revoked", "a client must keep the last CRL of an intermediate before a reload")
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, intermediate, "a CRL file that holds no CRL of an intermediate still trusted must be reported, naming it")
	require.ErrorContains(t, handshakeRevoked().clientErr, "Certificate revoked", "a client must keep the last CRL of an intermediate after a reload")

	// The reload that picks up the CA file that gained the root finds the CRL
	// file cut off, so a config is built under that CA file before a reload
	// reads the CRL file under it.
	writeConcatenated(t, ca, root, otherRoot)
	anotherCAs, err := os.ReadFile(other.ServerCRL)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(crl, anotherCAs[:len(anotherCAs)-10], 0o600))
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, "incomplete PEM block")
	copyFile(t, crl, other.ServerCRL)
	require.ErrorContains(t, handshakeRevoked().clientErr, "Certificate revoked", "a config built under a CA file that only gained a root must keep the last CRL of an intermediate")
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, intermediate, "a CA file that only gains a root must not clear the report of the intermediate's CRL")
	require.ErrorContains(t, handshakeRevoked().clientErr, "Certificate revoked", "a CA file that only gains a root must keep the last CRL of an intermediate")

	copyFile(t, ca, otherRoot)
	_, err = ReloadCachedFiles()
	require.NoError(t, err)
	s, ok := clientCRLsInForce.Load(crlWatch{crl: crl, files: clientFilesKey{ca: ca}})
	require.True(t, ok)
	require.Len(t, s.(*clientCRLState).crls, 1, "the CRL of an intermediate must be dropped once the CA file loses a certificate it held")
}

// TestClientConfigLogsOnceTheCRLsItDrops checks that a client logs a warning,
// naming the issuer, the scope and the CRL file, when it drops the last CRL of
// an intermediate that the CRL file holds no CRL of, and that it logs it once,
// not on every reload or config that follows. The last CRL of an intermediate
// is dropped once the CA file loses a certificate, and when it names no key and
// the CRL file comes to hold a CRL of its name that names one, which may be of
// a re-keyed intermediate. Neither is a reload error.
func TestClientConfigLogsOnceTheCRLsItDrops(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	root := path.Join(path.Dir(certs.ServerCA), "ca-cert.pem")
	intermediate := loadOneCert(t, certs.ServerCA)
	requireOneWarning := func(t *testing.T, logs *logtest.Logs, msg, crl string) {
		t.Helper()
		record := logs.Record(t, msg)
		require.Equal(t, "WARN", record["level"])
		require.Equal(t, intermediate.Subject.String(), record["issuer"])
		require.Equal(t, "complete", record["scope"])
		require.Equal(t, crl, record["crl"])
	}

	t.Run("once the CA file loses a certificate", func(t *testing.T) {
		ResetCachedFilesForTest(t)
		other := tlstest.CreateClientServerCertPairs(t.TempDir())
		live := t.TempDir()
		ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
		copyFile(t, ca, root)
		copyFile(t, crl, certs.ServerCRL)
		_, err := ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
		require.NoError(t, err)
		copyFile(t, crl, other.ServerCRL)
		_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
		require.NoError(t, err)

		logs := logtest.Capture(t, slog.LevelWarn)
		copyFile(t, ca, path.Join(path.Dir(other.ServerCA), "ca-cert.pem"))
		_, err = ReloadCachedFiles()
		require.NoError(t, err)
		requireOneWarning(t, logs, droppedOnCALossWarning, crl)

		_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
		require.NoError(t, err)
		_, err = ReloadCachedFiles()
		require.NoError(t, err)
		requireOneWarning(t, logs, droppedOnCALossWarning, crl)
	})

	t.Run("when it names no key and a CRL of its name names one", func(t *testing.T) {
		ResetCachedFilesForTest(t)
		keyPair, err := tls.LoadX509KeyPair(certs.ServerCA, strings.TrimSuffix(certs.ServerCA, "-cert.pem")+"-key.pem")
		require.NoError(t, err)
		reKeyed, reKeyedKey := selfSignedCA(t, 2, "", intermediate.RawSubject)
		namesItsKey, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: time.Now().Add(-time.Hour),
			NextUpdate: time.Now().Add(time.Hour),
		}, reKeyed, reKeyedKey)
		require.NoError(t, err)
		live := t.TempDir()
		ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
		copyFile(t, ca, root)
		copyFile(t, crl, crlFile(t, crlWithoutExtensions(t, intermediate, keyPair.PrivateKey.(*ecdsa.PrivateKey))))
		_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
		require.NoError(t, err)

		logs := logtest.Capture(t, slog.LevelWarn)
		copyFile(t, crl, crlFile(t, namesItsKey))
		_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
		require.NoError(t, err)
		requireOneWarning(t, logs, droppedWithoutKeyWarning, crl)

		_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
		require.NoError(t, err)
		_, err = ReloadCachedFiles()
		require.NoError(t, err)
		requireOneWarning(t, logs, droppedWithoutKeyWarning, crl)
	})
}

// TestClientConfigSaysWhenAKeptCRLIsRefused checks that when a client's CA
// file comes to refuse a CRL that the client kept, ReloadCachedFiles and the
// configs ClientConfig builds say that it was kept, and that a CRL of its
// issuer that names its key, put in the CRL file, clears it. A CRL that names
// no key, kept for an intermediate whose re-keyed certificate the CA file then
// gains, does not verify against the new key.
func TestClientConfigSaysWhenAKeptCRLIsRefused(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	other := tlstest.CreateClientServerCertPairs(t.TempDir())
	intermediate := loadOneCert(t, certs.ServerCA)
	keyPair, err := tls.LoadX509KeyPair(certs.ServerCA, strings.TrimSuffix(certs.ServerCA, "-cert.pem")+"-key.pem")
	require.NoError(t, err)
	reKeyed, _ := selfSignedCA(t, 2, "", intermediate.RawSubject)
	root := path.Join(path.Dir(certs.ServerCA), "ca-cert.pem")
	live := t.TempDir()
	ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
	copyFile(t, ca, root)
	namesNoKey := crlWithoutExtensions(t, intermediate, keyPair.PrivateKey.(*ecdsa.PrivateKey))
	require.NoError(t, os.WriteFile(crl, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: namesNoKey}), 0o600))
	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
	require.NoError(t, err)
	const kept = "the CA file refuses a CRL kept in force from an earlier CRL file"

	copyFile(t, crl, other.ServerCRL)
	rootPEM, err := os.ReadFile(root)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(ca, append(rootPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: reKeyed.Raw})...), 0o600))
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, kept, "a reload must say that the CRL the CA file refuses is one that was kept")
	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
	require.ErrorContains(t, err, kept, "a config must say that the CRL the CA file refuses is one that was kept")

	copyFile(t, crl, certs.ServerCRL)
	_, err = ReloadCachedFiles()
	require.NoError(t, err)
	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
	require.NoError(t, err, "a CRL of the issuer that names its key, put in the CRL file, must clear the CRL kept")
}

// TestReloadCachedFilesKeepsTheFilesOfACRLFileTheirCARefuses checks that a
// reload that finds the CA file of a client changed, but refusing the CRLs
// its CRL file holds, keeps the certificate, key and CA files it loaded
// before, with the CRLs in force, as a server's reload keeps its config, and
// reports the CRL file: committing the CA file would fail every config
// ClientConfig builds from then on, and with them every new gRPC dial, MySQL
// and LDAP connection, while the files it loaded before still validate that
// CRL file. Here the CA file gains a re-keyed certificate under the name of
// the CA, as a rotation to a new CA that keeps its name does, and the CRL
// file holds the CRL of the old key, which names no key, as `openssl ca
// -gencrl` writes by default. Once the CRL file holds CRLs that the new CA
// file validates, the next reload takes the files.
func TestReloadCachedFilesKeepsTheFilesOfACRLFileTheirCARefuses(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	serverCA := loadOneCert(t, certs.ServerCA)
	keyPair, err := tls.LoadX509KeyPair(certs.ServerCA, strings.TrimSuffix(certs.ServerCA, "-cert.pem")+"-key.pem")
	require.NoError(t, err)
	reKeyed, _ := selfSignedCA(t, 2, "", serverCA.RawSubject)
	files := newLiveClientFiles(t)
	files.install(certs)
	namesNoKey := crlWithoutExtensions(t, serverCA, keyPair.PrivateKey.(*ecdsa.PrivateKey))
	require.NoError(t, os.WriteFile(files.crl, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: namesNoKey}), 0o600))
	key := crlWatch{crl: files.crl, files: clientFilesKey{cert: files.cert, key: files.key, ca: files.ca}}
	cachedCAs := func() int {
		f, ok := cachedClientFiles.Load(key.files)
		require.True(t, ok)
		return len(f.(*clientFiles).caCertificates)
	}
	requireHandshake := func(msg string) {
		t.Helper()
		config, err := files.clientConfig(certs.ServerName)
		require.NoError(t, err, msg)
		res := handshake(t, serverRequiringClientsOf(t, certs), config)
		require.NoError(t, res.clientErr, msg)
		require.NoError(t, res.serverErr, msg)
	}
	requireHandshake("the client must be built from a CRL file its CA file validates")
	loaded, ok := cachedClientFiles.Load(key.files)
	require.True(t, ok)

	caPEM, err := os.ReadFile(certs.ServerCA)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(files.ca, append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: reKeyed.Raw})...), 0o600))
	generation := CachedFilesGeneration()
	changed, err := ReloadCachedFiles()
	require.ErrorContains(t, err, files.crl, "a reload must report the CRL file that the new CA file refuses")
	require.ErrorContains(t, err, "cannot be applied under the configured CA certificate")
	requireHandshake("a client must keep the files that validate its CRL file")
	require.False(t, changed, "a CA file that refuses the CRL file must not count as a change")
	require.Equal(t, generation, CachedFilesGeneration(), "the gRPC credentials must not be rebuilt from a CA file that refuses their CRL file")
	require.Equal(t, 1, cachedCAs(), "a reload must not cache a CA file that refuses the CRL file")
	s, ok := clientCRLsInForce.Load(key)
	require.True(t, ok)
	require.Same(t, loaded, s.(*clientCRLState).files, "the CRLs in force must stay those loaded with the files kept")
	require.ErrorContains(t, err, files.ca, "a reload must say which files it kept")

	// A CRL file that changes, and that the new CA file still refuses, is
	// taken under the files kept, as when they did not change.
	revoked := crlWithoutExtensions(t, serverCA, keyPair.PrivateKey.(*ecdsa.PrivateKey), loadOneCert(t, certs.RevokedServerCert).SerialNumber)
	require.NoError(t, os.WriteFile(files.crl, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: revoked}), 0o600))
	changed, err = ReloadCachedFiles()
	require.ErrorContains(t, err, files.ca)
	require.True(t, changed, "a CRL file taken under the files kept must count as a change")
	require.NotEqual(t, generation, CachedFilesGeneration())
	require.Equal(t, 1, cachedCAs())
	s, ok = clientCRLsInForce.Load(key)
	require.True(t, ok)
	require.Same(t, loaded, s.(*clientCRLState).files)
	require.Len(t, s.(*clientCRLState).crls, 1)
	require.Equal(t, revoked, s.(*clientCRLState).crls[0].Raw, "the CRL file must be taken under the files kept")
	requireHandshake("a client must keep the files that validate its CRL file")
	generation = CachedFilesGeneration()

	// The CRL file that names the key of the CA validates under both
	// certificates: the re-keyed one passes it over.
	copyFile(t, files.crl, certs.ServerCRL)
	changed, err = ReloadCachedFiles()
	require.NoError(t, err)
	require.True(t, changed)
	require.NotEqual(t, generation, CachedFilesGeneration())
	require.Equal(t, 2, cachedCAs(), "a reload must take the CA file once it validates the CRL file")
	requireHandshake("a client must be built from the files the reload took")
}

// TestReloadCachedFilesNamesTheCRLThatTheNewCAFileRefuses checks that when a
// reload keeps a client's files because their new CA file refuses a CRL that
// the CRL file holds, the error names that CRL, and not a CRL kept in force
// from an earlier CRL file that the new CA file refuses as well: the CRL file
// is what the operator has to fix. It also names the files kept that the
// client sets, here its CA file alone, with no empty path for the others.
// The CRL file loses the CRL of one CA, which is kept, while the CA file
// gains a re-keyed certificate under the name of each CA, the one of the kept
// CRL's CA listed first, and both CRLs name no key, so that neither verifies
// against the new keys.
func TestReloadCachedFilesNamesTheCRLThatTheNewCAFileRefuses(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	other := tlstest.CreateClientServerCertPairs(t.TempDir())
	namingNoKey := func(caFile string) (*x509.Certificate, []byte) {
		ca := loadOneCert(t, caFile)
		keyPair, err := tls.LoadX509KeyPair(caFile, strings.TrimSuffix(caFile, "-cert.pem")+"-key.pem")
		require.NoError(t, err)
		return ca, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlWithoutExtensions(t, ca, keyPair.PrivateKey.(*ecdsa.PrivateKey))})
	}
	reKeyed := func(serial int64, of *x509.Certificate) []byte {
		cert, _ := selfSignedCA(t, serial, "", of.RawSubject)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	keptCA, keptCRL := namingNoKey(certs.ServerCA)
	refusedCA, refusedCRL := namingNoKey(other.ServerCA)
	live := t.TempDir()
	ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
	writeConcatenated(t, ca, certs.ServerCA, other.ServerCA)
	require.NoError(t, os.WriteFile(crl, append(append([]byte(nil), keptCRL...), refusedCRL...), 0o600))
	_, err := ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
	require.NoError(t, err)

	keptPEM, err := os.ReadFile(certs.ServerCA)
	require.NoError(t, err)
	refusedPEM, err := os.ReadFile(other.ServerCA)
	require.NoError(t, err)
	var caPEM []byte
	for _, b := range [][]byte{keptPEM, reKeyed(2, keptCA), refusedPEM, reKeyed(3, refusedCA)} {
		caPEM = append(caPEM, b...)
	}
	require.NoError(t, os.WriteFile(ca, caPEM, 0o600))
	require.NoError(t, os.WriteFile(crl, refusedCRL, 0o600))
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, "keep what they held before", "the new CA file must refuse the CRL file for this test to be meaningful")
	require.ErrorContains(t, err, "the tls files ca "+ca+" keep what they held before", "a reload must name the files it kept that the client sets, and no empty path")
	require.ErrorContains(t, err, "the CRL from issuer "+refusedCA.Subject.CommonName, "a reload must name the CRL of the CRL file that the new CA file refuses")
	require.NotContains(t, err.Error(), "the CRL from issuer "+keptCA.Subject.CommonName, "a reload must not name a kept CRL as what the new CA file refuses in the CRL file")
}

// TestClientConfigWarnsOncePerCutOffOfItsCRLFile checks that a client warns
// once about a CRL file that ends in an incomplete PEM block, and again only
// once that file changes, not on every config it builds while the file stays
// so: the MySQL and LDAP clients build one per connection.
func TestClientConfigWarnsOncePerCutOffOfItsCRLFile(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	live := t.TempDir()
	ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
	copyFile(t, ca, certs.ServerCA)
	whole, err := os.ReadFile(certs.CombinedCRL)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(crl, whole, 0o600))
	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
	require.NoError(t, err)

	var warnings atomic.Int32
	warn := log.Warn
	log.Warn = func(string, ...slog.Attr) { warnings.Add(1) }
	t.Cleanup(func() { log.Warn = warn })
	configs := func() {
		t.Helper()
		for range 10 {
			_, err := ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
			require.NoError(t, err)
		}
	}

	require.NoError(t, os.WriteFile(crl, whole[:len(whole)-10], 0o600))
	configs()
	require.EqualValues(t, 1, warnings.Load(), "a CRL file cut off must be warned about once, not on every config")
	require.NoError(t, os.WriteFile(crl, whole[:len(whole)-20], 0o600))
	configs()
	require.EqualValues(t, 2, warnings.Load(), "a CRL file cut off elsewhere must be warned about again")
}

// TestClientConfigKeepsTheCAOfItsCRLsWhileItsCRLFileIsCutOff checks that a
// client config built while its CRL file is cut off, after a reload that added
// a CA to the CA file but could not load the CRL file with it, keeps the CA
// file that the CRLs it checks were loaded with: with the CA file cached since,
// the added CA would be trusted with none of its CRLs, and a server that the
// CRL file being written revokes would be accepted.
func TestClientConfigKeepsTheCAOfItsCRLsWhileItsCRLFileIsCutOff(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	added := tlstest.CreateClientServerCertPairs(t.TempDir())
	live := t.TempDir()
	ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
	copyFile(t, ca, certs.ServerCA)
	copyFile(t, crl, certs.ServerCRL)
	revokedServer, err := ServerConfig(added.RevokedServerCert, added.RevokedServerKey, "", "", added.ServerCA)
	require.NoError(t, err)
	handshakeRevoked := func() handshakeResult {
		config, err := ClientConfig(VerifyIdentity, "", "", ca, crl, added.RevokedServerName)
		require.NoError(t, err, "a client must still be built while its CRL file is written")
		return handshake(t, revokedServer, config)
	}
	require.Error(t, handshakeRevoked().clientErr, "the server of a CA not yet added must be refused for this test to be meaningful")

	// The CA file gains the added CA, and the CRL file, which gains that CA's
	// CRL, is read halfway through it: the reload caches the CA file, and
	// refuses the CRL file.
	writeConcatenated(t, ca, certs.ServerCA, added.ServerCA)
	firstCRL, err := os.ReadFile(certs.ServerCRL)
	require.NoError(t, err)
	addedCRL, err := os.ReadFile(added.ServerCRL)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(crl, append(append([]byte(nil), firstCRL...), addedCRL[:len(addedCRL)/2]...), 0o600))
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, "incomplete PEM block")
	require.ErrorContains(t, err, crl)
	require.Error(t, handshakeRevoked().clientErr, "a client must not trust a CA that no CRL was loaded with while its CRL file is written")

	// Once the CRL file is whole, the added CA is trusted, and its CRL
	// revokes the server.
	require.NoError(t, os.WriteFile(crl, append(append([]byte(nil), firstCRL...), addedCRL...), 0o600))
	_, err = ReloadCachedFiles()
	require.NoError(t, err)
	require.ErrorContains(t, handshakeRevoked().clientErr, "Certificate revoked")
}

// TestReloadCachedFilesRefusesAFileCutOffMidWrite checks that ReloadCachedFiles
// keeps what it loaded before when it finds a CA or CRL file that ends in an
// incomplete PEM block, as one read while it is written does, rather than load
// the blocks written so far as if they were the whole file.
func TestReloadCachedFilesRefusesAFileCutOffMidWrite(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	other := tlstest.CreateClientServerCertPairs(t.TempDir())
	live := t.TempDir()
	ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
	first, err := os.ReadFile(certs.ServerCA)
	require.NoError(t, err)
	second, err := os.ReadFile(other.ServerCA)
	require.NoError(t, err)
	whole := append(append([]byte(nil), first...), second...)
	require.NoError(t, os.WriteFile(ca, whole, 0o600))
	firstCRL, err := os.ReadFile(certs.ServerCRL)
	require.NoError(t, err)
	secondCRL, err := os.ReadFile(other.ServerCRL)
	require.NoError(t, err)
	wholeCRL := append(append([]byte(nil), firstCRL...), secondCRL...)
	require.NoError(t, os.WriteFile(crl, wholeCRL, 0o600))
	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, other.ServerName)
	require.NoError(t, err)
	key := crlWatch{crl: crl, files: clientFilesKey{ca: ca}}
	cachedCAs := func() int {
		f, ok := cachedClientFiles.Load(key.files)
		require.True(t, ok)
		return len(f.(*clientFiles).caCertificates)
	}
	crlsInForce := func() int {
		s, ok := clientCRLsInForce.Load(key)
		require.True(t, ok)
		return len(s.(*clientCRLState).crls)
	}
	require.Equal(t, 2, cachedCAs())
	require.Equal(t, 2, crlsInForce())

	// The CA file is read halfway through its second certificate.
	require.NoError(t, os.WriteFile(ca, append(append([]byte(nil), first...), second[:len(second)/2]...), 0o600))
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, "incomplete PEM block")
	require.ErrorContains(t, err, ca)
	require.Equal(t, 2, cachedCAs(), "a CA file cut off must not drop the CA certificate it has not written yet")

	// The CRL file is read halfway through its second CRL.
	require.NoError(t, os.WriteFile(ca, whole, 0o600))
	require.NoError(t, os.WriteFile(crl, append(append([]byte(nil), firstCRL...), secondCRL[:len(secondCRL)/2]...), 0o600))
	_, err = ReloadCachedFiles()
	require.ErrorContains(t, err, "incomplete PEM block")
	require.ErrorContains(t, err, crl)
	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, other.ServerName)
	require.NoError(t, err, "a client must still be built while its CRL file is written")
	require.Equal(t, 2, crlsInForce(), "a CRL file cut off must not drop the CRLs it has not written yet")

	// Once the files are whole again, they are taken.
	require.NoError(t, os.WriteFile(crl, wholeCRL, 0o600))
	_, err = ReloadCachedFiles()
	require.NoError(t, err)

	// Files that already ended so when a client first loaded them, which it
	// loads as it did before, are not ones caught while they are written: the
	// reloads that find them unchanged must not fail on them, nor the configs
	// built from them warn.
	ResetCachedFilesForTest(t)
	require.NoError(t, os.WriteFile(ca, append(append([]byte(nil), first...), second[:len(second)/2]...), 0o600))
	require.NoError(t, os.WriteFile(crl, append(append([]byte(nil), firstCRL...), secondCRL[:len(secondCRL)/2]...), 0o600))
	var warnings atomic.Int32
	warn := log.Warn
	log.Warn = func(string, ...slog.Attr) { warnings.Add(1) }
	t.Cleanup(func() { log.Warn = warn })
	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
	require.NoError(t, err, "a client must still be built from files whose last PEM block is cut off")
	_, err = ReloadCachedFiles()
	require.NoError(t, err)
	_, err = ClientConfig(VerifyIdentity, "", "", ca, crl, certs.ServerName)
	require.NoError(t, err)
	require.Zero(t, warnings.Load(), "a CRL file that has not changed since it was loaded is nothing to warn about")

	// Nor must a reload that finds another file of the client changed refuse
	// the CA file that was already cut off when it was loaded: only a file that
	// changed since is refused for it.
	clientCert, clientKey := path.Join(live, "cert.pem"), path.Join(live, "key.pem")
	copyFile(t, clientCert, certs.ClientCert)
	copyFile(t, clientKey, certs.ClientKey)
	_, err = ClientConfig(VerifyIdentity, clientCert, clientKey, ca, crl, certs.ServerName)
	require.NoError(t, err)
	copyFile(t, clientCert, other.ClientCert)
	copyFile(t, clientKey, other.ClientKey)
	changed, err := ReloadCachedFiles()
	require.NoError(t, err)
	require.True(t, changed, "a reload must take a new key pair next to a CA file that was already cut off when it was loaded")
}

// TestReloadCachedFilesCountsACRLThatAConfigReadWhileItReloads checks that a
// config built from other contents of a CRL file while ReloadCachedFiles comes
// to that file counts as a change, even when the file holds again what the
// last reload saw by the time it is read. gRPC credentials rebuild their config
// only when CachedFilesGeneration moves: without it, credentials built from the
// contents in between would keep them, until another reload with
// --tls-reload-on-sighup alone.
func TestReloadCachedFilesCountsACRLThatAConfigReadWhileItReloads(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	root := t.TempDir()
	file := func(name string) string { return path.Join(root, name) }
	tlstest.CreateCA(root)
	tlstest.CreateSignedCert(root, "ca", "02", "server", "server.example.com")
	tlstest.CreateCRL(root, "ca")
	crl := file("live-crl.pem")
	copyFile(t, crl, file("ca-crl.pem"))
	saw := file("saw-crl.pem")
	copyFile(t, saw, file("ca-crl.pem"))
	tlstest.RevokeCertAndRegenerateCRL(root, "ca", "server")
	clientConfig := func() {
		_, err := ClientConfig(VerifyIdentity, "", "", file("ca-cert.pem"), crl, "server.example.com")
		require.NoError(t, err)
	}
	clientConfig()
	changed, err := ReloadCachedFiles()
	require.NoError(t, err)
	require.False(t, changed, "the reload must have seen the CRL file for this test to be meaningful")

	// As the reload comes to the CRL file, a config is built from the newer
	// CRL, and the file then holds again what the last reload saw.
	t.Cleanup(func() { beforeCRLReload = nil })
	beforeCRLReload = func(crlWatch) {
		copyFile(t, crl, file("ca-crl.pem"))
		clientConfig()
		copyFile(t, crl, saw)
	}
	generation := CachedFilesGeneration()
	changed, err = ReloadCachedFiles()
	require.NoError(t, err)
	require.True(t, changed, "a config built from other contents of the CRL file during the reload must count as a change")
	require.NotEqual(t, generation, CachedFilesGeneration(), "the credentials built from the other contents must be rebuilt")
}

// TestReloadCachedFilesDoesNotRebuildAnUnchangedCRL checks that a reload that
// finds a CRL file, and the files cached for its configuration, as they were
// when the CRLs in force were loaded from it, neither parses nor validates
// those CRLs again, nor stores them anew, whether the configuration has its
// own certificate, key and CA files or is of a CRL file alone. It still
// reports the issuers whose last CRL stays in force, as the reload that kept
// it did.
func TestReloadCachedFilesDoesNotRebuildAnUnchangedCRL(t *testing.T) {
	SetFilesReloadedForTest(t, true)
	ResetCachedFilesForTest(t)
	certs := tlstest.CreateClientServerCertPairs(t.TempDir())
	live := t.TempDir()
	ca, crl := path.Join(live, "ca.pem"), path.Join(live, "crl.pem")
	writeConcatenated(t, ca, certs.ServerCA, certs.ClientCA)
	copyFile(t, crl, certs.CombinedCRL)
	_, err := ClientConfig(VerifyIdentity, certs.ClientCert, certs.ClientKey, ca, crl, certs.ServerName)
	require.NoError(t, err)
	_, err = ClientConfig(VerifyIdentity, "", "", "", crl, certs.ServerName)
	require.NoError(t, err)
	watches := []crlWatch{
		{crl: crl, files: clientFilesKey{cert: certs.ClientCert, key: certs.ClientKey, ca: ca}},
		{crl: crl},
	}

	// reloadUnchanged reloads the files, which did not change since the last
	// load of the CRL file, and returns what the reload reported.
	reloadUnchanged := func() error {
		t.Helper()
		loads := ClientCRLLoads()
		inForce := make([]any, len(watches))
		for i, w := range watches {
			var ok bool
			inForce[i], ok = clientCRLsInForce.Load(w)
			require.True(t, ok, "the CRLs of %v must be in force for this test to be meaningful", w)
		}
		changed, err := ReloadCachedFiles()
		require.False(t, changed, "files that did not change must not count as changed")
		require.Equal(t, loads, ClientCRLLoads(), "the CRLs of a CRL file that did not change must not be loaded again")
		for i, w := range watches {
			state, _ := clientCRLsInForce.Load(w)
			require.Same(t, inForce[i], state, "the CRLs in force of %v must stay as they were stored", w)
		}
		return err
	}
	require.NoError(t, reloadUnchanged())

	// The CRL file loses the CRL of the client CA, which both configurations
	// keep in force, and report on every reload until the CRL file holds one.
	copyFile(t, crl, certs.ServerCRL)
	changed, kept := ReloadCachedFiles()
	require.True(t, changed)
	require.ErrorContains(t, kept, "holds no CRL of")
	err = reloadUnchanged()
	require.EqualError(t, err, kept.Error(), "a reload that finds the CRL file unchanged must report the issuers whose last CRL stays in force, as the reload that kept it did")
	require.Equal(t, vterrors.Code(kept), vterrors.Code(err))
}
