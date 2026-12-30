// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package device keeps the definitions of the Android devices of the user, and it starts and stops their
// sandboxes. A device has a definition, a volume for its data, and a sandbox while it runs. The package
// opens no window.
package device

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode"
)

// DefaultImage is the image of a new device.
const DefaultImage = "redroid/redroid:16.0.0_64only-latest"

// Device is the definition of a device. The name of its file is the name of the device.
type Device struct {
	ID        string `json:"id"` // a part of the name of the volume, because another folder can have a device with the same name
	Image     string `json:"image"`
	Memory    string `json:"memory,omitempty"` // the limit of the memory, such as 4g, or empty for no limit
	CPUs      int    `json:"cpus,omitempty"`   // the number of processors, or 0 for all
	Width     int    `json:"width,omitempty"`  // the size of the screen in pixels, or 0 for the size of the image
	Height    int    `json:"height,omitempty"`
	Density   int    `json:"density,omitempty"`   // the density of the screen in DPI, or 0
	GPU       bool   `json:"gpu,omitempty"`       // Android draws with the GPU of this computer
	ADB       bool   `json:"adb,omitempty"`       // adb of this computer can connect
	Fold      bool   `json:"fold,omitempty"`      // the device folds, and the screen is the one of the open device
	Clipboard bool   `json:"clipboard,omitempty"` // the window shares the clipboard text of this computer
	Mute      bool   `json:"mute,omitempty"`      // the window plays no sound
	Bluetooth string `json:"bluetooth,omitempty"` // the device whose simulated radio this one uses, or empty for its own radio
	CacheDir  string `json:"cacheDir,omitempty"`  // the folder for the image and the data, or empty for the folder of rungvx
}

var (
	// names has the names of a device. A name is also a part of a file name and of a volume name.
	names = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$`)
	// sizes has the limits of the memory that rungvx accepts.
	sizes = regexp.MustCompile(`^[1-9][0-9]{0,18}[bkmgt]?$`)
	ids   = regexp.MustCompile(`^[a-z2-7]{8}$`)
)

// The largest values of a screen.
const (
	maxSide    = 8192
	maxDensity = 1000
)

// checkName returns an error when name cannot be the name of a device.
func checkName(name string) error {
	if !names.MatchString(name) {
		return fmt.Errorf("the name %q is not 1 to 40 letters, digits, and the characters - and _", name)
	}
	return nil
}

// Validate returns an error when a value of d is wrong. Each value becomes an argument of rungvx.
func (d Device) Validate() error {
	switch {
	case !ids.MatchString(d.ID):
		return fmt.Errorf("the id %q is not 8 characters from a to z and 2 to 7", d.ID)
	case d.Image == "" || strings.HasPrefix(d.Image, "-") || strings.ContainsFunc(d.Image, unicode.IsControl):
		return fmt.Errorf("the image %q is not the name of an image", d.Image)
	case d.CacheDir != "" && !filepath.IsAbs(d.CacheDir):
		return fmt.Errorf("the path %q of the cache is not complete", d.CacheDir)
	case d.Memory != "" && !sizes.MatchString(d.Memory):
		return fmt.Errorf("the memory %q is not a size such as 4g", d.Memory)
	case d.Bluetooth != "" && !names.MatchString(d.Bluetooth):
		return fmt.Errorf("the name %q is not the name of a device", d.Bluetooth)
	case d.CPUs < 0:
		return fmt.Errorf("the number of processors is %d", d.CPUs)
	}
	return d.validateScreen()
}

// validateScreen returns an error when the size of the screen is incomplete or outside the limits.
func (d Device) validateScreen() error {
	switch {
	case (d.Width == 0) != (d.Height == 0) || (d.Width == 0) != (d.Density == 0):
		return errors.New("the screen needs a width, a height, and a density")
	case min(d.Width, d.Height, d.Density) < 0 || max(d.Width, d.Height) > maxSide || d.Density > maxDensity:
		return fmt.Errorf("the screen is not from 1x1@1 to %dx%d@%d", maxSide, maxSide, maxDensity)
	}
	return nil
}

// Store is the folder with the definitions. It also has the control socket, the log, and the
// device states of each device.
type Store struct{ Dir string }

// Folder returns the folder of the devices of the user. It is beside the folder of the volumes of rungvx.
func Folder() (string, error) {
	if dir := os.Getenv("GVX_DEVICE_DIR"); dir != "" {
		return dir, nil
	}
	base, err := os.UserConfigDir()
	switch runtime.GOOS {
	case "windows":
		base, err = os.UserCacheDir() // the folder that does not follow the user to other computers
	case "darwin":
	default:
		if data := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(data) {
			base, err = data, nil
			break
		}
		base, err = os.UserHomeDir()
		base = filepath.Join(base, ".local", "share")
	}
	if err != nil {
		return "", fmt.Errorf("find the folder of the devices: %w", err)
	}
	return filepath.Join(base, "gvx", "devices"), nil
}

const definition = ".json"

// file returns the path of a file of the device name.
func (s Store) file(name, suffix string) string { return filepath.Join(s.Dir, name+suffix) }

// Create saves the definition of a new device. The device gets a new ID, so it never has the data of
// another one.
func (s Store) Create(name string, d Device) error {
	if err := checkName(name); err != nil {
		return err
	}
	d.ID = strings.ToLower(rand.Text()[:8])
	if err := d.Validate(); err != nil {
		return err
	}
	if d.Bluetooth != "" {
		other, err := s.Load(d.Bluetooth)
		if err != nil {
			return err
		}
		if other.Bluetooth != "" {
			return fmt.Errorf("the device %s uses the radio of %s itself", d.Bluetooth, other.Bluetooth)
		}
		// A device can stay after the other one is deleted. A name can load a device with other letter case.
		all, err := s.Names()
		if err != nil {
			return err
		}
		for _, user := range all {
			if u, err := s.Load(user); err == nil && strings.EqualFold(u.Bluetooth, name) {
				return fmt.Errorf("the device %s uses the radio of %s", user, u.Bluetooth)
			}
		}
	}
	text, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.file(name, definition), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("the device %s exists already", name)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(append(text, '\n'))
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

// Load reads the definition of a device.
func (s Store) Load(name string) (Device, error) {
	if err := checkName(name); err != nil {
		return Device{}, err
	}
	text, err := os.ReadFile(s.file(name, definition))
	if err != nil {
		return Device{}, noDevice(name, err)
	}
	var d Device
	in := json.NewDecoder(bytes.NewReader(text))
	in.DisallowUnknownFields() // a user can edit the file
	if err = in.Decode(&d); err == nil {
		err = d.Validate()
	}
	if err == nil && d.Bluetooth == name {
		err = errors.New("a device cannot use its own radio as the one of another device")
	}
	if err != nil {
		return Device{}, fmt.Errorf("correct the file %s: %w; after a removal of this file, the data stays in the volume android-%s-ID", s.file(name, definition), err, name)
	}
	return d, nil
}

// noDevice returns the error for a definition that gives err.
func noDevice(name string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("no device has the name %s", name)
	}
	return err
}

// Names returns the names of all devices in their order.
func (s Store) Names() ([]string, error) {
	files, err := os.ReadDir(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var all []string
	for _, f := range files {
		if name, ok := strings.CutSuffix(f.Name(), definition); ok && checkName(name) == nil {
			all = append(all, name)
		}
	}
	return all, err
}
