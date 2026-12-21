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

package bcore

import (
	"encoding/binary"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// MaxItem is the size of the largest return: a 4-byte code and
// binder_transaction_data_secctx.
const MaxItem = 4 + 72

// encodeCode returns a return that has no payload. The result is 4 bytes.
func encodeCode(code uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b[0:4], code)
	return b
}

// encodePtrCookie returns a return with a pointer and a cookie. The result
// is 20 bytes.
func encodePtrCookie(code uint32, ptr, cookie uint64) []byte {
	b := make([]byte, 20)
	le := binary.LittleEndian
	le.PutUint32(b[0:4], code)
	le.PutUint64(b[4:12], ptr)
	le.PutUint64(b[12:20], cookie)
	return b
}

// encodeCookie returns a return with one cookie. The result is 12 bytes.
func encodeCookie(code uint32, cookie uint64) []byte {
	b := make([]byte, 12)
	le := binary.LittleEndian
	le.PutUint32(b[0:4], code)
	le.PutUint64(b[4:12], cookie)
	return b
}

// encodeTransaction returns a transaction or a reply. The result is 68
// bytes. For BR_TRANSACTION_SEC_CTX it is 76 bytes, and the last 8 bytes
// hold secctx. For any other code secctx is ignored.
func encodeTransaction(code uint32, td linux.BinderTransactionData, secctx uint64) []byte {
	n := 68
	if code == uint32(linux.BR_TRANSACTION_SEC_CTX) {
		n = 76
	}
	b := make([]byte, n)
	le := binary.LittleEndian
	le.PutUint32(b[0:4], code)
	le.PutUint64(b[4:12], td.Target)
	le.PutUint64(b[12:20], td.Cookie)
	le.PutUint32(b[20:24], td.Code)
	le.PutUint32(b[24:28], td.Flags)
	le.PutUint32(b[28:32], td.SenderPID)
	le.PutUint32(b[32:36], td.SenderEUID)
	le.PutUint64(b[36:44], td.DataSize)
	le.PutUint64(b[44:52], td.OffsetsSize)
	le.PutUint64(b[52:60], td.Buffer)
	le.PutUint64(b[60:68], td.Offsets)
	if n == 76 {
		le.PutUint64(b[68:76], secctx)
	}
	return b
}
