// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package android

import (
	"io/fs"
	"strconv"
	"strings"
	"unicode"
)

// ImportFolder is the folder of the guest that gets a dropped file first. It is not on the
// shared storage, so an import never waits for a program of Android.
const ImportFolder = tempFolder

const (
	// importPrefix starts the name of each import.
	importPrefix = "gvx-import-"
	// downloads is the folder of the shared storage that gets the dropped files.
	downloads = "/sdcard/Download"
	// Android allows 255 bytes. Leave room for the suffix added on a collision.
	maxDownloadName = 240
)

// placeScript moves the file $1 into the folder downloads and prints its new name, which is
// $2$3. When that name exists, the file gets a number, such as $2-2$3. The file first gets
// a hidden name in the same folder. So a file with its new name is always complete.
const placeScript = `s=$1; n=$2; e=$3; d=` + downloads + `; t=$d/.${s##*/}
[ -d "$d" ] || { echo "the storage of Android is not ready" >&2; exit 4; }
mv -T "$s" "$t" || exit 5
i=1; f=$n$e
while [ $i -le 99 ]; do
  if [ ! -e "$d/$f" ] && [ ! -L "$d/$f" ]; then
    mv -n -T "$t" "$d/$f" || exit 6
    [ -e "$t" ] || { printf '%s\n' "$f"; exit $?; }
  fi
  i=$((i+1)); f=$n-$i$e
done
echo "99 files have this name" >&2; exit 3
`

// NewImport returns a new file name for the folder ImportFolder.
func NewImport() string { return importPrefix + newID() }

// InstallCommand returns the command that installs an APK file. The file is the standard
// input, and it has size bytes.
func InstallCommand(size int64) []string {
	// The installer moves the data with splice, which needs a pipe. The standard input
	// of a command is not a pipe, so cat makes one.
	return []string{"sh", "-c", `cat | cmd package install -r -S "$1"`, "sh", strconv.FormatInt(size, 10)}
}

// ValidDownloadName reports whether name is a single file name outside the staging namespace.
func ValidDownloadName(name string) bool {
	if len(name) > maxDownloadName || name == "." || !fs.ValidPath(name) ||
		strings.ContainsAny(name, `/\`) || strings.ContainsFunc(name, unicode.IsControl) {
		return false
	}
	// Stale import cleanup removes hidden files with this pattern.
	hidden, ok := strings.CutPrefix(name, ".")
	return !ok || !validImportName(hidden)
}

func validImportName(name string) bool {
	id, ok := strings.CutPrefix(name, importPrefix)
	if !ok || len(id) != 2*idBytes {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// PlaceCommand moves an import created with NewImport to the user's downloads.
// It adds a number if name already exists, or returns nil if either name is invalid.
func PlaceCommand(temp, name string) []string {
	if !validImportName(temp) || !ValidDownloadName(name) {
		return nil
	}
	base, ext := name, ""
	if dot := strings.LastIndexByte(name, '.'); dot > 0 {
		base, ext = name[:dot], name[dot:]
	}
	return []string{"sh", "-c", placeScript, "sh", ImportFolder + "/" + temp, base, ext}
}

// RemoveImportCommand removes an import created with NewImport, including its hidden copy.
// It returns nil for an invalid import name.
func RemoveImportCommand(temp string) []string {
	if !validImportName(temp) {
		return nil
	}
	return []string{"rm", "-f", ImportFolder + "/" + temp, downloads + "/." + temp}
}

// CleanImportsCommands returns the commands that remove the imports that are older than one
// day. An import has the time of its transfer.
func CleanImportsCommands() [][]string {
	return [][]string{
		cleanCommand(ImportFolder, importPrefix+idPattern),
		cleanCommand(downloads, "."+importPrefix+idPattern),
	}
}
