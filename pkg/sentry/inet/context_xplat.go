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

package inet

import "z.gfire.dev/gvx/pkg/context"

type ctxNamespaceKey struct{}

// CtxNamespace is a Context.Value key for a referenced *Namespace carried by
// off-task contexts (such as io_uring workerContext). A typed (*Namespace)(nil)
// value signals a fail-closed identity with no captured network namespace.
var CtxNamespace ctxNamespaceKey

// NamespaceFromContext returns a referenced *Namespace from ctx and reports
// whether ctx explicitly binds a network namespace. Callers must DecRef a
// non-nil ns; when bound is true and ns is nil, callers must fail closed
// rather than falling back to the root network namespace.
func NamespaceFromContext(ctx context.Context) (ns *Namespace, bound bool) {
	v := ctx.Value(CtxNamespace)
	if v == nil {
		return nil, false
	}
	return v.(*Namespace), true
}
