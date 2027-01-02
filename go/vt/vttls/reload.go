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
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"vitess.io/vitess/go/vt/log"
	"vitess.io/vitess/go/vt/proto/vtrpc"
	"vitess.io/vitess/go/vt/vterrors"
)

// clientFilesKey identifies the files that a client config is built
// from, other than its CRL, which ClientConfig reads on every call.
// cert and key are either both set or both empty.
type clientFilesKey struct {
	cert, key, ca string
}

// clientFiles is what was loaded from the files of a clientFilesKey: the
// first load from one read of each file, a reload from reads of them that
// agree.
type clientFiles struct {
	certificates []tls.Certificate
	roots        *x509.CertPool
	// caCertificates are the certificates in the CA file, which the
	// CRLs may be signed by.
	caCertificates []*x509.Certificate
	digest         [sha256.Size]byte
	// fileDigests are the SHA-256 digests of the certificate, key and CA
	// files apart, so that a reload refuses only a file that changed for
	// ending in an incomplete PEM block, see incompletePEM.
	fileDigests [3][sha256.Size]byte
}

// crlWatch identifies a CRL file and the configuration whose CA its CRLs
// are validated under.
type crlWatch struct {
	crl   string
	files clientFilesKey
}

// clientCRLState is what the configs built from a CRL file check, kept so
// that the next read of the file keeps the last CRL of each issuer that the
// file no longer holds a CRL of; see KeepLastCRLs. It also keeps the files
// that the CRLs were loaded with, so that credentials that cannot be built
// again while the CRL file cannot be used are built from the last files and
// CRLs that loaded together, see LastLoadedClientConfig.
type clientCRLState struct {
	// crls are the CRLs that the configs built from the file check.
	crls []*x509.RevocationList
	// ca are the CA certificates that crls were kept under.
	ca []*x509.Certificate
	// files are what the certificate, key and CA files of the configuration
	// held when crls were kept, under the CA certificates ca of them.
	files *clientFiles
	// missing is the error of the issuers whose last CRL crls kept, or nil,
	// so that a client warns once per change of its text, and a reload that
	// finds the file unchanged reports it again.
	missing error
	// digest is the SHA-256 digest of the contents of the file that crls
	// were kept from, so that only a file that changed since is refused for
	// ending in an incomplete PEM block.
	digest [sha256.Size]byte
	// incomplete is the digest of the last contents of the file that ended
	// in an incomplete PEM block and that a config passed over, so that a
	// client warns once per change of them, not on every config it builds.
	incomplete [sha256.Size]byte
	// loaded is the ClientCRLLoads of the read of the file that crls were
	// kept from, so that credentials fall back to them only when they were
	// loaded after the config the credentials use was built, see
	// LastLoadedClientConfig.
	loaded uint64
}

// clientFileContents are the contents of the files of a clientFilesKey.
type clientFileContents struct {
	cert, key, ca []byte
}

var (
	// cachedClientFiles maps each clientFilesKey that ClientConfig
	// loaded to its *clientFiles. A load that fails is not cached, so
	// the next call tries again.
	cachedClientFiles sync.Map
	// watchedCRLs maps the crlWatch of each CRL file that ClientConfig
	// read to the SHA-256 digest of its contents when last seen by
	// ReloadCachedFiles, or to the zero digest once ClientConfig read
	// contents that ReloadCachedFiles has not seen.
	watchedCRLs sync.Map
	// clientCRLsInForce maps the crlWatch of each CRL file that ClientConfig
	// or ReloadCachedFiles read, while FilesReloaded, to its *clientCRLState.
	clientCRLsInForce sync.Map
	// clientCRLLocks maps the crlWatch of each CRL file that ClientConfig
	// or ReloadCachedFiles read, while FilesReloaded, to the *sync.Mutex held
	// from reading the file to storing what is in force, so that a slower
	// read cannot store an older CRL over the one a later read stored.
	clientCRLLocks sync.Map

	// filesReloaded is what SetFilesReloaded set.
	filesReloaded atomic.Bool

	// reloadMu is held by ReloadCachedFiles, by the first load of the files
	// of a clientFilesKey while it caches what it read, see loadClientFiles,
	// and, while FilesReloaded, by the first load of a CRL file until it is
	// watched, which reads a regular file alone under it, so that a reload
	// cannot pass by a first load that then caches files from before a
	// rotation the reload saw. No read that may wait, such as one of a named
	// pipe, is made under it.
	reloadMu sync.Mutex
	// reloadRuns counts the runs of ReloadCachedFiles, under reloadMu.
	reloadRuns uint64
	// clientFilesLocks maps each clientFilesKey to the *sync.Mutex that its
	// first load holds, so that the files are read once, and a first load
	// waits only for another first load of the same files, as the load of
	// each path once did before reloads.
	clientFilesLocks      sync.Map
	cachedFilesGeneration atomic.Uint64
	// clientCRLLoads numbers the loads of the CRL files of client configs,
	// see ClientCRLLoads.
	clientCRLLoads atomic.Uint64

	// readFile reads the certificate, key, CA and CRL files, see
	// readTLSFile. Tests replace it to change the files between two reads.
	readFile = readTLSFile
	// beforeCRLReload, when set, runs as ReloadCachedFiles comes to a CRL
	// file, before it takes the lock of that file, so a test can build a
	// config from it in that window. It runs each time the lock is taken:
	// twice in one reload for the CRL files of files whose new CA file
	// refuses one of them, which are read again under the files kept. Nil
	// outside tests.
	beforeCRLReload func(crlWatch)
)

// maxReadAttempts bounds how many times the files of a configuration
// are read again, looking for two reads in a row that agree, before
// the files are taken as still changing.
const maxReadAttempts = 5

// SetFilesReloaded records whether the process reloads its TLS files, as
// --tls-reload-on-sighup and --tls-reload-interval have it do, and is called
// once the flags are parsed, before any TLS config is built. Only a process
// that reloads its files keeps the last CRL of an issuer its CRL file no
// longer holds a CRL of, see KeepLastCRLs, and only its reloads refuse a TLS
// file whose last PEM block is cut off, see IncompletePEM. A process that does
// not takes its CRL files as they are, as Vitess did before reloads.
func SetFilesReloaded(reloaded bool) {
	filesReloaded.Store(reloaded)
}

// FilesReloaded returns what SetFilesReloaded recorded.
func FilesReloaded() bool {
	return filesReloaded.Load()
}

// notRegularFileError is the error of a TLS file that a reload refuses
// because it is not a regular file, see readTLSFile.
type notRegularFileError struct {
	path, kind string
}

func (e *notRegularFileError) Error() string {
	return fmt.Sprintf("the TLS file %s is a %s, not a regular file, so a reload cannot read it again: what it held at startup stays in use. Point the flag at a regular file to have the file reloaded", e.path, e.kind)
}

// ErrorCode is the vtrpc code of e, see vterrors.Code.
func (e *notRegularFileError) ErrorCode() vtrpc.Code { return vtrpc.Code_FAILED_PRECONDITION }

// tlsFileError is the error of a TLS file that could not be read, or whose
// contents could not be used. It says what was being done, keeps the cause,
// so that errors.Is and errors.As reach it, and carries the vtrpc code that
// fits the cause. An error of vterrors.Wrapf would do neither: errors.Is does
// not see the cause through it, and its code is UNKNOWN for a cause that is
// not a vterror, such as the *fs.PathError of a file that cannot be read.
type tlsFileError struct {
	msg   string
	code  vtrpc.Code
	cause error
}

func (e *tlsFileError) Error() string { return e.msg + ": " + e.cause.Error() }

// Unwrap returns the cause of e, for errors.Is and errors.As.
func (e *tlsFileError) Unwrap() error { return e.cause }

// Cause returns the cause of e, for vterrors.Cause and vterrors.RootCause.
func (e *tlsFileError) Cause() error { return e.cause }

// ErrorCode is the vtrpc code of e, see vterrors.Code.
func (e *tlsFileError) ErrorCode() vtrpc.Code { return e.code }

// tlsFileReadError adds what was being read to err, the error of a TLS file
// that could not be read. Its code is the code of err when err has one, as a
// notRegularFileError has, NOT_FOUND for a file that is not there,
// PERMISSION_DENIED for a file that may not be read, and FAILED_PRECONDITION
// for any other file that cannot be read, such as a directory.
func tlsFileReadError(err error, format string, args ...any) error {
	code := vterrors.Code(err)
	if code == vtrpc.Code_UNKNOWN {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			code = vtrpc.Code_NOT_FOUND
		case errors.Is(err, fs.ErrPermission):
			code = vtrpc.Code_PERMISSION_DENIED
		default:
			code = vtrpc.Code_FAILED_PRECONDITION
		}
	}
	return &tlsFileError{msg: fmt.Sprintf(format, args...), code: code, cause: err}
}

// tlsFileContentsError adds what was being done to err, the error of TLS
// files whose contents could not be used, such as a certificate and a key
// that are not a pair. Its code is INVALID_ARGUMENT, as for the CRLs of a CRL
// file that cannot be used, see unsupportedCRL.
func tlsFileContentsError(err error, format string, args ...any) error {
	return &tlsFileError{msg: fmt.Sprintf(format, args...), code: vtrpc.Code_INVALID_ARGUMENT, cause: err}
}

// readTLSFile reads the TLS file at path. With regularOnly, as a reload reads,
// it refuses a file that is not a regular file once its symbolic links are
// followed, a named pipe, a device or a socket, with a notRegularFileError,
// and without waiting on it: opening a named pipe whose one-shot writer has
// exited waits until another writer comes, which would hold up the reload,
// and every reload after it, for good, and a file of process substitution,
// such as `<(vault kv get -field=key secret/tls)`, holds nothing the second
// time it is read. The file is examined before it is opened, so that a
// named pipe is refused without being opened: opening it would wake a writer
// that waits for a reader, and closing it again would leave that writer's
// write with no reader, so that the read that ClientConfig then makes of the
// pipe finds nothing. The file is also opened without waiting for a writer,
// and examined again as it was opened, so that the file read is the file
// examined rather than one that replaced it in between. What such a file held
// at startup is in the config in use, and a reload has no way to read it
// again. The load at startup reads such files as it did before reloads.
func readTLSFile(path string, regularOnly bool) ([]byte, error) {
	if !regularOnly {
		return os.ReadFile(path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if err := regularFile(path, info); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err = f.Stat(); err != nil {
		return nil, err
	}
	if err := regularFile(path, info); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

// sharedRead is what the first read of a certificate, key or CA file that is
// not a regular file read, see readSharedTLSFile.
type sharedRead struct {
	mu   sync.Mutex
	done bool
	body []byte
}

// sharedReads maps the path of each certificate, key or CA file that is not a
// regular file to its *sharedRead.
var sharedReads sync.Map

// readSharedTLSFile reads the certificate, key or CA file at path, with read,
// for a first load, as the load of a server at startup and the first load of a
// client's files read them. A file that is not a regular file, such as a named
// pipe that is written once or a file of process substitution, is read once
// per process, and every setting that names it shares that read, as Vitess
// shared the load of each path before these files could be reloaded: a second
// read would wait on the pipe for good, or find nothing, so a server and a
// client given the same such key, as `--grpc-key` and `--tablet-grpc-key` can
// be, would no longer both load. A read that fails is not shared, and is made
// again by the next load. A regular file is read on every call, and a CRL file
// is not read with this: the configs built from a CRL file read what it holds
// when they are built, as they did before.
func readSharedTLSFile(path string, read func(path string, regularOnly bool) ([]byte, error)) ([]byte, error) {
	if info, err := os.Stat(path); err != nil || info.Mode().IsRegular() {
		return read(path, false)
	}
	r, _ := sharedReads.LoadOrStore(path, &sharedRead{})
	shared := r.(*sharedRead)
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if !shared.done {
		body, err := read(path, false)
		if err != nil {
			return nil, err
		}
		shared.body, shared.done = body, true
	}
	return shared.body, nil
}

// regularFile returns a notRegularFileError when info, of the file at path,
// is not that of a regular file.
func regularFile(path string, info os.FileInfo) error {
	mode := info.Mode()
	if mode.IsRegular() {
		return nil
	}
	kind := "special file"
	switch {
	case mode&os.ModeNamedPipe != 0:
		kind = "named pipe"
	case mode&os.ModeDevice != 0:
		kind = "device"
	case mode&os.ModeSocket != 0:
		kind = "socket"
	case mode.IsDir():
		kind = "directory"
	}
	return &notRegularFileError{path: path, kind: kind}
}

// IncompletePEM returns an error when the PEM contents of f end in a block
// that is cut off: a file read while it is being written holds the blocks
// written so far, and is used as if they were all of it. A reload that finds
// one keeps what it loaded before, rather than drop a CA certificate or a CRL
// until the next reload. The load at startup does not check this, so that a
// process that starts with such a file today still starts.
func IncompletePEM(f TLSFileContents) error {
	rest := f.Contents
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
	}
	if bytes.Contains(rest, pemBegin) || endsInCutOffBegin(rest) {
		return vterrors.Errorf(vtrpc.Code_FAILED_PRECONDITION, "the file %s ends in an incomplete PEM block, as a file read while it is written does", f.Path)
	}
	return nil
}

var pemBegin = []byte("-----BEGIN")

// endsInCutOffBegin reports whether rest, what follows the last whole PEM
// block of a file, ends in the opening line of a block cut off before it says
// -----BEGIN in full, such as "-----BEGI": the file holds a block that is
// still being written, though rest does not contain -----BEGIN. A file cut off
// where one block ends and the next begins cannot be told from a whole one.
func endsInCutOffBegin(rest []byte) bool {
	last := rest[bytes.LastIndexByte(rest, '\n')+1:]
	return len(last) > 0 && bytes.HasPrefix(pemBegin, last)
}

// CachedFilesGeneration returns a number that changes whenever
// ReloadCachedFiles finds that a file changed. A config built by
// ClientConfig before it changed may hold what the files held before.
func CachedFilesGeneration() uint64 {
	return cachedFilesGeneration.Load()
}

// ClientCRLLoads returns a number that grows whenever ClientConfig or
// ReloadCachedFiles loads what the configs built from a CRL file check, and
// stores it for LastLoadedClientConfig. Credentials that read it before they
// build a config are no older than any such load that it counts: a read of a
// CRL file that is not a regular file, such as a named pipe, which
// ClientConfig takes as it is, stores nothing.
func ClientCRLLoads() uint64 {
	return clientCRLLoads.Load()
}

// loadClientFiles returns what the files of k hold, read on the first call
// for k and again by every ReloadCachedFiles that finds them changed.
func loadClientFiles(k clientFilesKey) (*clientFiles, error) {
	if f, ok := cachedClientFiles.Load(k); ok {
		return f.(*clientFiles), nil
	}
	lock, _ := clientFilesLocks.LoadOrStore(k, &sync.Mutex{})
	mu := lock.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	if f, ok := cachedClientFiles.Load(k); ok {
		return f.(*clientFiles), nil
	}
	reloadMu.Lock()
	runs := reloadRuns
	reloadMu.Unlock()

	// The first load reads each file once, as Vitess did before its files
	// could be reloaded, because a file may hold something that is read once
	// and then holds nothing: a key from `--tablet-grpc-key <(vault kv get
	// -field=key secret/tls)` is empty on the second read, and the two reads
	// of readConsistently would agree on the empty file. Only a reload needs
	// two reads that agree, and it can afford to require them: a file it
	// cannot read again has already given what it holds to the config in use.
	// The files are read with no lock held but the one of k, since a read of
	// a named pipe waits for its writer: the first loads of other files, and
	// the reloads, do not wait for it.
	contents, err := k.read(false)
	if err != nil {
		return nil, err
	}
	f, err := contents.parse(k)
	if err != nil {
		return nil, err
	}
	reloadMu.Lock()
	defer reloadMu.Unlock()
	if reloadRuns != runs {
		// A reload ran while the files were read, and passed them over, since
		// they were not cached yet: what they held may be from before a
		// rotation the reload saw, and nothing reads them again before the
		// next reload, which only the next SIGHUP may bring. They are read
		// again as a reload reads them, which refuses a named pipe without
		// waiting on it. When they cannot be, as for a file that holds what it
		// has only once, what the first read found is kept, as a reload keeps
		// what it loaded.
		if again, err := k.readConsistently(); err == nil && again.incompletePEM(k, f) == nil {
			if fresh, err := again.parse(k); err == nil {
				f = fresh
			}
		}
	}
	cachedClientFiles.Store(k, f)
	return f, nil
}

// String names the files of k that are set, for the errors that name them
// all: a client with a CA file alone, as --tablet-grpc-ca without a client
// certificate gives, sets no certificate or key.
func (k clientFilesKey) String() string {
	var files []string
	if k.cert != "" {
		files = append(files, "cert "+k.cert, "key "+k.key)
	}
	if k.ca != "" {
		files = append(files, "ca "+k.ca)
	}
	return strings.Join(files, ", ")
}

// readConsistently reads the files of k until two reads in a row agree, so
// that the contents it returns are of one set of files, rather than, say, the
// old key pair and the new CA of a rotation that replaced the files between
// the reads. ReloadCachedFiles reads this way; the load at startup does not,
// see loadClientFiles. A file that is not a regular file is refused, see
// readTLSFile.
func (k clientFilesKey) readConsistently() (clientFileContents, error) {
	contents, err := k.read(true)
	if err != nil {
		return contents, err
	}
	for attempt := 1; ; attempt++ {
		again, err := k.read(true)
		if err != nil {
			return again, err
		}
		if again.digest() == contents.digest() {
			return contents, nil
		}
		if attempt == maxReadAttempts {
			return again, vterrors.Errorf(vtrpc.Code_UNAVAILABLE, "the tls files %s kept changing across %d attempts to read them consistently", k, maxReadAttempts)
		}
		contents = again
	}
}

// read reads the files of k, refusing a file that is not a regular file with
// regularOnly, see readTLSFile. Without it, as a first load reads them, a file
// that is not a regular file is read once per process, see readSharedTLSFile.
func (k clientFilesKey) read(regularOnly bool) (clientFileContents, error) {
	var (
		c   clientFileContents
		err error
	)
	readOne := func(path string) ([]byte, error) {
		if regularOnly {
			return readFile(path, true)
		}
		return readSharedTLSFile(path, readFile)
	}
	if k.cert != "" {
		if c.cert, err = readOne(k.cert); err != nil {
			return c, tlsFileReadError(err, "failed to load tls certificate, cert %s, key: %s", k.cert, k.key)
		}
		if c.key, err = readOne(k.key); err != nil {
			return c, tlsFileReadError(err, "failed to load tls certificate, cert %s, key: %s", k.cert, k.key)
		}
	}
	if k.ca != "" {
		if c.ca, err = readOne(k.ca); err != nil {
			// The cause, as for the certificate and the key above: the path
			// alone leaves an operator looking for a file that is there.
			return c, tlsFileReadError(err, "failed to read ca file: %s", k.ca)
		}
	}
	return c, nil
}

func (c clientFileContents) digest() [sha256.Size]byte {
	h := sha256.New()
	for _, content := range [][]byte{c.cert, c.key, c.ca} {
		// Length-prefixed, so that no two sets of files digest alike.
		_ = binary.Write(h, binary.BigEndian, uint64(len(content)))
		h.Write(content)
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func (c clientFileContents) parse(k clientFilesKey) (*clientFiles, error) {
	f := &clientFiles{digest: c.digest(), fileDigests: c.fileDigests()}
	if k.cert != "" {
		crt, err := tls.X509KeyPair(c.cert, c.key)
		if err != nil {
			return nil, tlsFileContentsError(err, "failed to load tls certificate, cert %s, key: %s", k.cert, k.key)
		}
		f.certificates = []tls.Certificate{crt}
	}
	if k.ca != "" {
		f.roots = x509.NewCertPool()
		if !f.roots.AppendCertsFromPEM(c.ca) {
			return nil, vterrors.Errorf(vtrpc.Code_UNKNOWN, "failed to append certificates from ca file: %s", k.ca)
		}
		f.caCertificates = parseX509Certificates(c.ca)
	}
	return f, nil
}

// loadClientCRL returns the checker of the CRLs that the CRL file of w
// holds, and has ReloadCachedFiles watch the file. files is what the caller
// loaded from the other files of w. While FilesReloaded, the CRLs are
// validated under the CA certificates that are cached for them by the time
// the CRL file is read, which a reload may have replaced since, so the files
// returned, rather than files, are what the config is to be built from. With
// reloaded, it fails where ReloadedClientConfig does.
func loadClientCRL(w crlWatch, files *clientFiles, reloaded bool) (*clientFiles, *crlChecker, error) {
	if FilesReloaded() {
		loaded, checker, err := loadReloadedClientCRL(w, files, reloaded)
		if _, notRegular := errors.AsType[*notRegularFileError](err); !notRegular || reloaded {
			return loaded, checker, err
		}
		// A CRL file that is not a regular file, such as a named pipe, cannot
		// be reloaded, and reading it may wait for a writer: it is taken as it
		// is, as below, with no lock held, so that no reload, and no config
		// of another CRL file, waits on that read. ReloadCachedFiles reports
		// it.
		return readClientCRL(w, files)
	}
	// The CRL file is taken as it is, as Vitess did before reloads, and
	// configs built at once do not wait for each other. Nothing reloads the
	// files of a process that does not reload them, so no lock is held: a
	// read of a named pipe waits for its writer, and holds up nothing else.
	return readClientCRL(w, files)
}

// readClientCRL returns the checker of the CRLs that the CRL file of w holds,
// under the CA certificates of files, taking the file as it is, and has
// ReloadCachedFiles watch the file.
func readClientCRL(w crlWatch, files *clientFiles) (*clientFiles, *crlChecker, error) {
	body, err := readFile(w.crl, false)
	if err != nil {
		return nil, nil, err
	}
	crls, err := parseCRLSet(w.crl, body)
	if err != nil {
		return nil, nil, err
	}
	checker, err := newCRLCheckerFrom(crls, files.caCertificates)
	if err != nil {
		return nil, nil, err
	}
	watchCRL(w, body)
	return files, checker, nil
}

// loadReloadedClientCRL is loadClientCRL while FilesReloaded. It reads the
// CRL file under its lock, and so refuses, with a notRegularFileError, a file
// that is not a regular file, rather than wait on it while it holds the lock
// that reloadClientCRL takes with reloadMu held. With reloaded, it fails on a
// CRL file that ends in an incomplete PEM block, see ReloadedClientConfig.
func loadReloadedClientCRL(w crlWatch, files *clientFiles, reloaded bool) (*clientFiles, *crlChecker, error) {
	if _, watched := watchedCRLs.Load(w); !watched {
		reloadMu.Lock()
		defer reloadMu.Unlock()
	}
	mu := clientCRLLock(w)
	mu.Lock()
	defer mu.Unlock()
	// Taken under the lock, so that no call stores what is in force for
	// older CA certificates than the ones an earlier call stored it for: a
	// call that was delayed since it loaded its files would drop the CRL of a
	// CA that has been added to the CA file meanwhile.
	if cached, ok := cachedClientFiles.Load(w.files); ok {
		files = cached.(*clientFiles)
	}
	issuers := files.caCertificates
	body, err := readFile(w.crl, true)
	if err != nil {
		return nil, nil, err
	}
	var previous clientCRLState
	p, hadPrevious := clientCRLsInForce.Load(w)
	if hadPrevious {
		previous = *p.(*clientCRLState)
	}
	digest := sha256.Sum256(body)
	if err := IncompletePEM(TLSFileContents{Path: w.crl, Contents: body}); err != nil && hadPrevious && digest != previous.digest {
		// A CRL file caught while it is written: the configs built from it
		// so far keep checking what they checked, with the files those CRLs
		// were loaded with, and the next read takes the file once it is whole.
		// Not the files cached since: a CA that a reload added while it could
		// not load the CRL file would be trusted with none of its CRLs, see
		// LastLoadedClientConfig. Neither what is in force nor the digest
		// ReloadCachedFiles compares is changed. Credentials built again after
		// a reload are told instead, so that they try again once the file is
		// whole, whatever it then holds: the file may be put back as it was,
		// which no reload counts as a change.
		if reloaded {
			return nil, nil, err
		}
		// A config built from files older than the ones a reload cached since
		// is one built from contents no reload has seen, so the next reload
		// that takes the file whole counts a change, even when the file is
		// put back as it was, see watchCRL: credentials first built from this
		// config, as a gRPC connection's are, are then built again from the
		// files that reload cached, rather than keep the older ones until
		// another file changes.
		if files != previous.files {
			watchedCRLs.Store(w, [sha256.Size]byte{})
		}
		files = previous.files
		checker, checkerErr := newCRLCheckerFrom(previous.crls, files.caCertificates)
		if checkerErr != nil {
			return nil, nil, checkerErr
		}
		if digest != previous.incomplete {
			log.Warn("A client's CRL file ends in an incomplete PEM block; the CRLs it held before stay in force",
				slog.String("crl", w.crl), slog.Any("error", err))
			state := previous
			state.incomplete = digest
			clientCRLsInForce.Store(w, &state)
		}
		return files, checker, nil
	}
	crls, err := parseCRLSet(w.crl, body)
	if err != nil {
		return nil, nil, err
	}
	// The last CRL of each issuer that the CRL file holds none of stays in
	// force, as for a server: halfway through a rotation to another CA, the
	// CRL file can hold that CA's CRL alone. A config is still built, as one
	// was before, and ReloadCachedFiles reports the CRL file; it is logged
	// here whenever what is kept changes, and so is a CRL dropped, once.
	inForce, dropped, missing := keepLastCRLs(previous.crls, crls, issuers, previous.ca)
	checker, err := newKeptCRLChecker(inForce, crls, issuers)
	if err != nil {
		return nil, nil, err
	}
	state := &clientCRLState{crls: inForce, ca: issuers, files: files, digest: digest, loaded: clientCRLLoads.Add(1)}
	if missing != nil {
		state.missing = missing
		if previous.missing == nil || missing.Error() != previous.missing.Error() {
			log.Warn("A client's CRL file holds no CRL of an issuer it still trusts; that issuer's last CRL stays in force",
				slog.String("crl", w.crl), slog.Any("error", missing))
		}
	}
	clientCRLsInForce.Store(w, state)
	dropped.Log(slog.String("crl", w.crl))
	watchCRL(w, body)
	return files, checker, nil
}

// clientCRLLock returns the lock of the CRL file of w, see clientCRLLocks.
func clientCRLLock(w crlWatch) *sync.Mutex {
	lock, _ := clientCRLLocks.LoadOrStore(w, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

// watchCRL has ReloadCachedFiles watch the CRL file of w, whose
// contents body a config was just built from. When those contents are
// not the ones ReloadCachedFiles last saw, the next reload counts a
// change whatever it finds, so that the configs built from either the
// contents it saw or these are built again: keeping the digest it saw
// would miss a file that changes back, and storing this one would miss
// a change that only ClientConfig has read.
func watchCRL(w crlWatch, body []byte) {
	digest := sha256.Sum256(body)
	if seen, loaded := watchedCRLs.LoadOrStore(w, digest); loaded && seen != digest {
		watchedCRLs.Store(w, [sha256.Size]byte{})
	}
}

// ReloadCachedFiles reads again the certificate, key, CA and CRL files
// of the configs that ClientConfig built, so that the configs it
// builds from then on use what the files now hold. The files of a
// config are loaded together, from two reads of them in a row that
// agree: when any of them cannot be loaded, or they keep changing, the
// config keeps all that was loaded before, and the error is returned;
// so does a file that ends in an incomplete PEM block, see IncompletePEM.
// The files of a config are also loaded together with the CRL files of
// the configs built from them: when the CA file that changed refuses the
// CRLs that one of those CRL files holds, the config keeps all that was
// loaded before, the CRLs in force included, as a server's reload keeps its
// config, and the error is returned. Its CRL files are then read under the
// files kept, as when they did not change. Taking such a CA file would fail
// every config that ClientConfig builds from then on, while the files kept
// still validate the CRL file, and trust a CA with none of its CRLs: the
// next reload takes it once the CRL file validates under it. A CRL file that
// cannot be read or parsed, or that ends in an incomplete PEM block, is not
// refused by the CA file in particular, and neither is a CRL kept in force,
// see newKeptCRLChecker: neither keeps the files of its config. A CRL file
// that cannot be read or parsed, that ends in an incomplete PEM block, or
// that the CA of its configuration does not validate, is reported, and does
// not count as a change; ClientConfig fails while it cannot be parsed or
// validated. A CRL file that holds no CRL of an
// issuer still trusted, whose last CRL the configs keep in force, see
// KeepLastCRLs, is reported too, and counts as a change when it changed.
// What the configs built from a CRL file check from then on is stored
// for the next read of the file to keep from, as ClientConfig stores it,
// since a config may be built long after the reload: a gRPC connection
// builds its own on its next handshake. ReloadCachedFiles reports whether
// any file changed.
func ReloadCachedFiles() (changed bool, err error) {
	reloadMu.Lock()
	defer reloadMu.Unlock()
	reloadRuns++

	var errs []error
	fresh := make(map[clientFilesKey]*clientFiles)
	cachedClientFiles.Range(func(k, cached any) bool {
		key := k.(clientFilesKey)
		contents, err := key.readConsistently()
		if err == nil && contents.digest() == cached.(*clientFiles).digest {
			return true
		}
		if err == nil {
			err = contents.incompletePEM(key, cached.(*clientFiles))
		}
		var files *clientFiles
		if err == nil {
			files, err = contents.parse(key)
		}
		if err != nil {
			errs = append(errs, err)
			return true
		}
		fresh[key] = files
		return true
	})

	watches := make(map[clientFilesKey][]crlWatch)
	watchedCRLs.Range(func(w, _ any) bool {
		watch := w.(crlWatch)
		watches[watch.files] = append(watches[watch.files], watch)
		return true
	})
	// reportCRL adds what a reload of the CRL file of watch found to what
	// ReloadCachedFiles reports.
	reportCRL := func(watch crlWatch, crlChanged bool, missing, err error) {
		if err != nil {
			errs = append(errs, vterrors.Wrapf(err, "failed to load crl file: %s", watch.crl))
			return
		}
		// The CRL file is used all the same, with the last CRL of each issuer
		// it holds none of, and reported on every reload until it is fixed.
		if missing != nil {
			errs = append(errs, vterrors.Wrapf(missing, "crl file: %s", watch.crl))
		}
		if crlChanged {
			changed = true
		}
	}

	// The files that changed are cached with what the configs built from their
	// CRL files check under them, unless their CA file refuses one of those
	// CRL files.
	reloaded := make(map[crlWatch]bool)
	for key, files := range fresh {
		results, err := reloadClientFiles(key, files, watches[key])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		changed = true
		for _, r := range results {
			reloaded[r.watch] = true
			reportCRL(r.watch, r.changed, r.missing, r.err)
		}
	}

	// The CRLs of the other files are validated under the files cached for
	// them, as ClientConfig validates them.
	for _, ws := range watches {
		for _, watch := range ws {
			if reloaded[watch] {
				continue
			}
			if beforeCRLReload != nil {
				beforeCRLReload(watch)
			}
			crlChanged, missing, err := reloadClientCRL(watch)
			reportCRL(watch, crlChanged, missing, err)
		}
	}

	if changed {
		cachedFilesGeneration.Add(1)
	}
	return changed, vterrors.Aggregate(errs)
}

// crlReloadResult is what ReloadCachedFiles found of the CRL file of watch,
// see reloadClientCRL.
type crlReloadResult struct {
	watch   crlWatch
	changed bool
	missing error
	err     error
}

// reloadClientFiles caches fresh, what ReloadCachedFiles read of the files of
// key that changed, and stores what the configs built from each CRL file of
// watches, those of key, check under fresh, holding the lock of every one of
// those files from reading it to storing it, so that no config is built in
// between from the files or the CRLs of one without the other. When fresh
// refuses the CRLs that one of those files holds, nothing is stored, and the
// error is returned. Otherwise it returns what it found of each CRL file, as
// reloadClientCRL does. The caller holds reloadMu.
func reloadClientFiles(key clientFilesKey, fresh *clientFiles, watches []crlWatch) ([]crlReloadResult, error) {
	// All before any lock is taken, so that a test can build a config from
	// any of the files in that window.
	if beforeCRLReload != nil {
		for _, watch := range watches {
			beforeCRLReload(watch)
		}
	}
	// No other call takes the lock of more than one CRL file, and no call
	// that holds one waits for reloadMu, so these cannot deadlock.
	for _, watch := range watches {
		mu := clientCRLLock(watch)
		mu.Lock()
		defer mu.Unlock()
	}
	reloads := make([]*crlReload, len(watches))
	results := make([]crlReloadResult, len(watches))
	var refused []error
	for i, watch := range watches {
		r, err := readClientCRLForReload(watch, fresh)
		if refusal, ok := errors.AsType[*crlRefusedError](err); ok {
			refused = append(refused, vterrors.Wrapf(refusal.err, "failed to load crl file: %s", watch.crl))
		}
		reloads[i], results[i] = r, crlReloadResult{watch: watch, err: err}
	}
	if len(refused) > 0 {
		return nil, vterrors.Wrapf(vterrors.Aggregate(refused), "the tls files %s keep what they held before, since their CA file refuses the CRLs of a CRL file of theirs", key)
	}
	cachedClientFiles.Store(key, fresh)
	for i, r := range reloads {
		if r != nil {
			results[i].changed, results[i].missing = r.store(), r.missing
		}
	}
	return results, nil
}

// reloadClientCRL reads the CRL file of w for ReloadCachedFiles, validates
// its CRLs under the CA certificates cached for w, and stores what the configs
// built from it check from then on, under the lock of the file, as
// loadClientCRL does. It reports whether the file changed since a reload last
// saw it, or a config was built from contents a reload has not seen. A file
// that changed since and ends in an incomplete PEM block is refused, and so is
// one that is not a regular file, see readTLSFile. A file that still holds
// what the CRLs in force were loaded from, under the same CA certificates, is
// neither parsed nor validated again, and nothing is stored, see
// readClientCRLForReload. It also returns the error of the issuers whose last
// CRL stays in force, if any. The caller holds reloadMu.
func reloadClientCRL(w crlWatch) (changed bool, missing error, err error) {
	mu := clientCRLLock(w)
	mu.Lock()
	defer mu.Unlock()

	// A configuration of a CRL file alone has no files cached, and its
	// configs are built from none, as ClientConfig builds them.
	files := &clientFiles{}
	if f, ok := cachedClientFiles.Load(w.files); ok {
		files = f.(*clientFiles)
	}
	r, err := readClientCRLForReload(w, files)
	if err != nil {
		if refusal, ok := errors.AsType[*crlRefusedError](err); ok {
			err = refusal.err
		}
		return false, nil, err
	}
	return r.store(), r.missing, nil
}

// crlRefusedError is the error of a CRL file whose own CRLs the CA
// certificates they were validated under refuse, rather than only CRLs kept
// in force from an earlier CRL file, see readClientCRLForReload.
type crlRefusedError struct {
	err error
}

func (e *crlRefusedError) Error() string { return e.err.Error() }

// Unwrap returns the error of the checker that refused the CRLs.
func (e *crlRefusedError) Unwrap() error { return e.err }

// crlReload is what readClientCRLForReload read of the CRL file of w, for
// store to store.
type crlReload struct {
	w crlWatch
	// seen is what watchedCRLs held for w when the file was read.
	seen [sha256.Size]byte
	// state is what the configs built from the file check from then on,
	// but for its loaded, which store sets, or nil when what they check
	// stays as it was stored.
	state   *clientCRLState
	missing error
	// dropped are the CRLs in force that state drops, which store logs.
	dropped DroppedCRLs
}

// readClientCRLForReload reads the CRL file of w for ReloadCachedFiles, and
// validates its CRLs under the CA certificates of files, without storing
// anything, see reloadClientCRL. When those CA certificates refuse the CRLs
// that the file holds, rather than only CRLs kept in force from an earlier
// CRL file, the error is a *crlRefusedError. The caller holds reloadMu and
// the lock of the file.
func readClientCRLForReload(w crlWatch, files *clientFiles) (*crlReload, error) {
	// What a reload last saw, or the zero digest a config built from other
	// contents stored, read under the lock that such a config stores it
	// under: read before the lock, it would miss a config built from other
	// contents in between, and a file that then changed back would not count
	// as a change, leaving that config's credentials on contents no reload
	// has read.
	var seen [sha256.Size]byte
	if v, ok := watchedCRLs.Load(w); ok {
		seen = v.([sha256.Size]byte)
	}
	// Under the lock, and the caller holds reloadMu: a named pipe is refused
	// without waiting on it.
	body, err := readFile(w.crl, true)
	if err != nil {
		return nil, err
	}
	var previous clientCRLState
	p, hadPrevious := clientCRLsInForce.Load(w)
	if hadPrevious {
		previous = *p.(*clientCRLState)
	}
	// Only a file that changed since it was last taken is refused: one that
	// was already so then is not caught while it is written, and refusing it
	// would fail every reload until a restart.
	digest := sha256.Sum256(body)
	// What a reload on a timer finds nearly every time: the file holds what
	// the CRLs in force were loaded from, which is what the last reload saw,
	// under the CA certificates of files, which they were loaded under, and
	// no config passed the file over since for ending in an incomplete PEM
	// block. Parsing and validating the file again would give those CRLs
	// again, so they stay as they were stored, with the ClientCRLLoads they
	// were loaded at. Credentials that read a later ClientCRLLoads before they
	// were built then no longer fall back to them, see LastLoadedClientConfig,
	// and need not: a config built from other contents of the file, or from
	// other files, would have stored its CRLs, the zero digest, or an
	// incomplete digest, so those credentials were built from these CRLs and
	// files. A configuration of a CRL file alone has no files, and its CRLs
	// are validated under none.
	if hadPrevious && digest == seen && digest == previous.digest && previous.incomplete == [sha256.Size]byte{} &&
		(previous.files == files || w.files == clientFilesKey{}) {
		return &crlReload{w: w, seen: seen, missing: previous.missing}, nil
	}
	if digest != seen && (!hadPrevious || digest != previous.digest) {
		if err = IncompletePEM(TLSFileContents{Path: w.crl, Contents: body}); err != nil {
			return nil, err
		}
	}
	crls, err := parseCRLSet(w.crl, body)
	if err != nil {
		return nil, err
	}
	issuers := files.caCertificates
	inForce, dropped, missing := keepLastCRLs(previous.crls, crls, issuers, previous.ca)
	if _, err = newKeptCRLChecker(inForce, crls, issuers); err != nil {
		// The refusal names the CRL of the CRL file that issuers refuse, not
		// the one of the CRLs in force, which can be a CRL kept from an
		// earlier CRL file.
		if _, freshErr := newCRLCheckerFrom(crls, issuers); freshErr != nil {
			return nil, &crlRefusedError{err: freshErr}
		}
		return nil, err
	}
	state := &clientCRLState{crls: inForce, ca: issuers, files: files, digest: digest, missing: missing}
	return &crlReload{w: w, seen: seen, state: state, missing: missing, dropped: dropped}, nil
}

// store stores what r read, logs the CRLs it drops, and reports whether the
// file changed since a reload last saw it, or a config was built from contents
// a reload has not seen. The caller holds reloadMu and the lock of the file.
func (r *crlReload) store() bool {
	if r.state == nil {
		return false
	}
	r.state.loaded = clientCRLLoads.Add(1)
	clientCRLsInForce.Store(r.w, r.state)
	r.dropped.Log(slog.String("crl", r.w.crl))
	if r.state.digest == r.seen {
		return false
	}
	// A config built without the lock, as loadClientCRL builds them while
	// FilesReloaded is false, may have stored the zero digest meanwhile,
	// which the next reload then counts as a change.
	watchedCRLs.CompareAndSwap(r.w, r.seen, r.state.digest)
	return true
}

// fileDigests returns the SHA-256 digests of the certificate, key and CA
// contents of c.
func (c clientFileContents) fileDigests() [3][sha256.Size]byte {
	return [3][sha256.Size]byte{sha256.Sum256(c.cert), sha256.Sum256(c.key), sha256.Sum256(c.ca)}
}

// incompletePEM returns the error of the first file of k whose contents c
// end in an incomplete PEM block, see IncompletePEM, of the files that changed
// since loaded was loaded from them: a file that was already so when it was
// loaded is not one caught while it is written, and refusing it would fail
// every reload until a restart.
func (c clientFileContents) incompletePEM(k clientFilesKey, loaded *clientFiles) error {
	digests := c.fileDigests()
	for i, f := range []TLSFileContents{{Path: k.cert, Contents: c.cert}, {Path: k.key, Contents: c.key}, {Path: k.ca, Contents: c.ca}} {
		if digests[i] == loaded.fileDigests[i] {
			continue
		}
		if err := IncompletePEM(f); err != nil {
			return err
		}
	}
	return nil
}
