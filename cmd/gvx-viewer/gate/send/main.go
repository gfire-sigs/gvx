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

// Command send gives files of this computer to the package drop, as a drop on the window of
// the viewer does it. So each command, each time limit, and each text is the one of the
// viewer.
//
// Usage: send -control PATH [-break | -pause] FILE...
//
// PATH is the control socket of a sandbox with Android. With -break, the command closes the
// connection after the first MiB of the first import. With -pause, it pauses the sandbox at
// that time, and it continues the sandbox 5 seconds later.
//
// The command prints each message that the title of the viewer shows. Before the end of the
// connection of -break, it also prints a line about it. The exit code is 0 when all files
// arrived, 1 for a failure, and 2 for wrong arguments.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing/fstest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/drop"
)

const (
	// firstPart is the size of the data before the end of the connection or the pause.
	firstPart = 1 << 20
	// pauseTime is the time between the pause and the request to continue.
	pauseTime = 5 * time.Second
	// pauseLimit is the longest time of the request to pause or to continue.
	pauseLimit = 30 * time.Second
)

// client is a connection to the control socket. *ctrl.Client satisfies it.
type client interface {
	drop.Conn
	Pause(ctx context.Context) error
	Unpause(ctx context.Context) error
}

// dialer connects to the control socket at path.
type dialer func(path string, capabilities ...string) (client, error)

func main() {
	os.Exit(run(os.Args[1:], func(path string, capabilities ...string) (client, error) {
		c, err := ctrl.Dial(path, capabilities...)
		if err != nil {
			return nil, err
		}
		return c, nil
	}, os.Stdout, os.Stderr))
}

// run sends the files in args and returns the exit code.
func run(args []string, dial dialer, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("send", flag.ContinueOnError)
	flags.SetOutput(stderr)
	control := flags.String("control", "", "the control `socket` of the sandbox")
	broken := flags.Bool("break", false, "close the connection after the first MiB of the first import")
	pause := flags.Bool("pause", false, "pause the sandbox after the first MiB of the first import, for 5 seconds")
	err := flags.Parse(args)
	if err != nil || *control == "" || flags.NArg() == 0 || *broken && *pause {
		fmt.Fprintln(stderr, "usage: send -control PATH [-break | -pause] FILE...")
		return 2
	}
	out := &printer{w: stdout}
	f := &fault{done: make(chan error, 1)}
	switch {
	case *broken:
		f.run = func(c drop.Conn) {
			out.write(fmt.Sprintf("The connection ends after %d bytes of the import", firstPart))
			f.done <- c.Close()
		}
	case *pause:
		f.run = func(drop.Conn) { f.pause(func() (client, error) { return dial(*control, ctrl.CapPause) }) }
	}
	var s *drop.Sender
	s = drop.New(func(capabilities ...string) (drop.Conn, error) {
		c, err := dial(*control, capabilities...)
		if err != nil {
			return nil, err
		}
		return faultyConn{c, f}, nil
	}, func() { out.print(s.Message()) })
	s.Drop(hostFiles(flags.Args()))
	if err := f.wait(s); err != nil {
		fmt.Fprintf(stderr, "send: %v\n", err)
		return 1
	}
	n := flags.NArg()
	if text, _ := s.Message(); text != fmt.Sprintf("%d of %d files arrived", n, n) {
		return 1
	}
	return 0
}

// printer writes each new message in one line.
type printer struct {
	mu   sync.Mutex
	w    io.Writer
	last int // the number of the last message
}

// print writes the message of a Sender.
func (p *printer) print(text string, number int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if text != "" && number != p.last {
		fmt.Fprintln(p.w, text)
	}
	p.last = number
}

// write writes another text.
func (p *printer) write(text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fmt.Fprintln(p.w, text)
}

// hostFiles is a drop of files of this computer. As in the file system of ggwd, each file is
// in a folder. The number of the folder keeps the order of the files.
type hostFiles []string

// Open opens a folder or a file.
func (h hostFiles) Open(name string) (fs.File, error) {
	folders := fstest.MapFS{}
	for i, file := range h {
		entry := fmt.Sprintf("%03d/%s", i, filepath.Base(file))
		if entry == name {
			f, err := os.Open(file)
			return hostFile{f}, err
		}
		folders[entry] = &fstest.MapFile{}
	}
	return folders.Open(name)
}

// hostFile is an open file. The method AbsPath marks it as a dropped one.
type hostFile struct{ *os.File }

// AbsPath returns the path of the file.
func (f hostFile) AbsPath() string { return f.Name() }

// fault is the end of the connection or the pause during the first import.
type fault struct {
	run   func(c drop.Conn) // nil for no fault
	once  sync.Once
	begun atomic.Bool
	done  chan error // gets the result of run
}

// start starts the fault one time.
func (f *fault) start(c drop.Conn) {
	f.once.Do(func() {
		f.begun.Store(true)
		f.run(c)
	})
}

// pause pauses the sandbox. It returns after the pause started.
func (f *fault) pause(dial func() (client, error)) {
	if err := change(dial, client.Pause); err != nil {
		f.done <- fmt.Errorf("pause the sandbox: %w", err)
		return
	}
	time.AfterFunc(pauseTime, func() {
		err := change(dial, client.Unpause)
		if err != nil {
			err = fmt.Errorf("continue the sandbox: %w", err)
		}
		f.done <- err
	})
}

// change pauses or continues the sandbox on a new connection.
func change(dial func() (client, error), request func(client, context.Context) error) error {
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), pauseLimit)
	defer cancel()
	return request(c, ctx)
}

// wait waits for the end of the drop and of the fault. After an error of the fault, it ends
// the drop, because a drop waits for the end of a pause without a limit.
func (f *fault) wait(s *drop.Sender) error {
	ended := make(chan struct{})
	go func() {
		s.Wait()
		close(ended)
	}()
	select {
	case err := <-f.done:
		if err != nil {
			s.Close()
			return err
		}
		<-ended
		return nil
	case <-ended:
	}
	switch {
	case f.run == nil:
		return nil
	case !f.begun.Load():
		return errors.New("no import had 1 MiB")
	}
	return <-f.done
}

// faultyConn starts a fault after the first MiB of an import.
type faultyConn struct {
	drop.Conn
	f *fault
}

// Import calls Import of the connection.
func (c faultyConn) Import(ctx context.Context, dir, name string, size int64, src io.Reader) error {
	if c.f.run != nil {
		src = &firstReader{Reader: src, left: firstPart, end: func() { c.f.start(c.Conn) }}
	}
	return c.Conn.Import(ctx, dir, name, size, src)
}

// firstReader calls end before each read after the first left bytes.
type firstReader struct {
	io.Reader
	left int
	end  func()
}

// Read reads the next part of the file.
func (r *firstReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		r.end()
		return r.Reader.Read(p)
	}
	n, err := r.Reader.Read(p[:min(len(p), r.left)])
	r.left -= n
	return n, err
}
