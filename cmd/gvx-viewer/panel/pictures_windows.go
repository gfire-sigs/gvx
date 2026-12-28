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

import "golang.org/x/sys/windows"

// picturesFolder returns the Pictures folder of the user.
func picturesFolder() (string, error) {
	return folderPath(windows.FOLDERID_Pictures)
}

// folderPath returns the path of the known folder id, also when the folder does not exist.
func folderPath(id *windows.KNOWNFOLDERID) (string, error) {
	return windows.KnownFolderPath(id, windows.KF_FLAG_DONT_VERIFY)
}
