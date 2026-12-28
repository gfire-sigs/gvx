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

package panel

import (
	"testing"

	"golang.org/x/sys/windows"
)

// Windows knows the path of a folder that does not exist. The panel makes the folder with
// its first file.
func TestFolderPath(t *testing.T) {
	for name, id := range map[string]*windows.KNOWNFOLDERID{
		"Pictures": windows.FOLDERID_Pictures, "SavedPictures": windows.FOLDERID_SavedPictures, "CameraRoll": windows.FOLDERID_CameraRoll,
		"PhotoAlbums": windows.FOLDERID_PhotoAlbums, "Playlists": windows.FOLDERID_Playlists, "SavedGames": windows.FOLDERID_SavedGames,
	} {
		if path, err := folderPath(id); err != nil || path == "" {
			t.Errorf("%s: the path is %q, and the error is %v", name, path, err)
		}
	}
}
