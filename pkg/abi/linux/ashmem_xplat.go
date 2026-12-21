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

package linux

// Ashmem protocol constants. Each constant is a literal from the ashmem
// protocol tables.

// ASHMEM_NAME_LEN is the length limit of an ashmem region name, in bytes.
const ASHMEM_NAME_LEN = 256

// Ashmem ioctl numbers.
const (
	ASHMEM_SET_NAME         = 0x41007701
	ASHMEM_GET_NAME         = 0x81007702
	ASHMEM_SET_SIZE         = 0x40087703
	ASHMEM_GET_SIZE         = 0x00007704
	ASHMEM_SET_PROT_MASK    = 0x40087705
	ASHMEM_GET_PROT_MASK    = 0x00007706
	ASHMEM_PIN              = 0x40087707
	ASHMEM_UNPIN            = 0x40087708
	ASHMEM_GET_PIN_STATUS   = 0x00007709
	ASHMEM_PURGE_ALL_CACHES = 0x0000770a
)

// Ashmem purge status values.
const (
	ASHMEM_NOT_PURGED = 0
	ASHMEM_WAS_PURGED = 1
)

// Ashmem pin status values.
const (
	ASHMEM_IS_UNPINNED = 0
	ASHMEM_IS_PINNED   = 1
)
