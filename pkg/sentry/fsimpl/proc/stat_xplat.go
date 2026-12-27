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

package proc

import (
	"bytes"
	"strconv"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// statStartStackField is the number of the startstack field in
// /proc/[pid]/stat. Fields count from 1, as in proc_pid_stat(5).
const statStartStackField = 28

// newTaskInodeWithStartStack returns the /proc/[pid] directory of task, as
// newTaskInode builds it for a thread group. The stat file of the directory
// is a startStackStatData, which sets field 28 (startstack). The stat files
// in /proc/[pid]/task keep 0 in field 28. If the directory does not have the
// shape that newTaskInode gives it, the directory keeps the upstream stat
// file.
func (fs *filesystem) newTaskInodeWithStartStack(ctx context.Context, task *kernel.Task, pidns *kernel.PIDNamespace, fakeCgroupControllers map[string]string) (kernfs.Inode, error) {
	inode, err := fs.newTaskInode(ctx, task, pidns, true, fakeCgroupControllers)
	if err != nil {
		return nil, err
	}
	owned, ok := inode.(*taskOwnedInode)
	if !ok {
		return inode, nil
	}
	dir, ok := owned.Inode.(*taskInode)
	if !ok {
		return inode, nil
	}
	// No dentry refers to the directory yet, so no reader sees the change. RemoveStatic
	// fails when the directory has no stat file, and then the directory gets none.
	if err := dir.OrderedChildren.RemoveStatic(ctx, "stat"); err == nil {
		stat := fs.newTaskOwnedInode(ctx, task, fs.NextIno(), 0o444, &startStackStatData{
			task: task, pidns: pidns, tgstats: true,
		})
		dir.OrderedChildren.Populate(map[string]kernfs.Inode{"stat": stat})
	}
	return inode, nil
}

// startStackStatData is the stat file of /proc/[pid]. It writes the line of
// taskStatData and sets field 28 (startstack) to the value of statStartStack.
//
// +stateify savable
type startStackStatData struct {
	taskStatData
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (s *startStackStatData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	start := buf.Len()
	if err := s.taskStatData.Generate(ctx, buf); err != nil {
		return err
	}
	line, ok := setStatField(buf.Bytes()[start:], statStartStackField, uint64(statStartStack(ctx, s.task)))
	if !ok {
		return nil
	}
	buf.Truncate(start)
	buf.Write(line)
	return nil
}

// setStatField returns a copy of the stat line with field n set to v. Fields
// count from 1, as in proc_pid_stat(5). Field 2 is the command name in
// parentheses. The name can hold spaces and parentheses, so the count starts
// after the last ')'. setStatField returns false when the line has no field n.
func setStatField(line []byte, n int, v uint64) ([]byte, bool) {
	end := bytes.LastIndexByte(line, ')')
	if end < 0 || n < 3 {
		return nil, false
	}
	// Field 3 starts after ") ".
	begin := end + 2
	if begin > len(line) {
		return nil, false
	}
	for field := 3; field < n; field++ {
		i := bytes.IndexByte(line[begin:], ' ')
		if i < 0 {
			return nil, false
		}
		begin += i + 1
	}
	width := bytes.IndexAny(line[begin:], " \n")
	if width <= 0 {
		return nil, false
	}
	out := make([]byte, 0, len(line)+20)
	out = append(out, line[:begin]...)
	out = strconv.AppendUint(out, v, 10)
	out = append(out, line[begin+width:]...)
	return out, true
}

// statStartStack returns the value of field 28 (startstack) of /proc/[pid]/stat
// for t. The value is the start of the argument strings. It is an address inside
// the main stack, not the initial stack pointer that Linux reports. It returns 0
// when the context has no task, which is the kernel context or an io_uring
// worker, when the reader cannot trace t, or when t has no memory manager.
func statStartStack(ctx context.Context, t *kernel.Task) hostarch.Addr {
	reader := kernel.TaskFromContext(ctx)
	if reader == nil {
		return 0
	}
	// One call verifies the access and takes a reference on the memory manager.
	m, err := reader.CanTraceAndGetMM(t, false)
	if err != nil || m == nil {
		return 0
	}
	defer m.DecUsers(ctx)
	return m.ArgvStart()
}
