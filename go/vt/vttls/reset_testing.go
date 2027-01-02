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

import "testing"

// ResetCachedFilesForTest forgets every file that ClientConfig loaded, and
// every read of a file that is not a regular file that first loads share, see
// readSharedTLSFile, now and again once the test t ends, so that
// ReloadCachedFiles reloads, and reports on, only the files of t, not those of
// a test before it whose files are gone. It panics outside a test binary.
func ResetCachedFilesForTest(t testing.TB) {
	if !testing.Testing() {
		panic("vttls.ResetCachedFilesForTest called outside a test")
	}
	resetCachedFiles()
	t.Cleanup(resetCachedFiles)
}

// resetCachedFiles forgets every file that ClientConfig loaded.
func resetCachedFiles() {
	reloadMu.Lock()
	defer reloadMu.Unlock()
	cachedClientFiles.Clear()
	watchedCRLs.Clear()
	clientCRLsInForce.Clear()
	sharedReads.Clear()
}

// SetFilesReloadedForTest sets what FilesReloaded returns for the rest of
// the test t, and puts back what it returned before once t ends. It panics
// outside a test binary.
func SetFilesReloadedForTest(t testing.TB, reloaded bool) {
	if !testing.Testing() {
		panic("vttls.SetFilesReloadedForTest called outside a test")
	}
	previous := FilesReloaded()
	SetFilesReloaded(reloaded)
	t.Cleanup(func() { SetFilesReloaded(previous) })
}
