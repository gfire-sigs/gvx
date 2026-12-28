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

// Package route reads the places of a route from a GPX file or from a KML file.
package route

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
)

const (
	// step is the time between two places of a route that has no usable times.
	step = time.Second
	// maxPlaces is the largest number of places in a file.
	maxPlaces = 200_000
	// maxBytes is the size of the largest file.
	maxBytes = 32 << 20
	// maxToken is the size of the longest tag or text. The text of a KML line has all its places.
	maxToken = 8 << 20
	// maxLevels is the largest number of elements that are in each other.
	maxLevels = 100
)

var (
	errFormat = errors.New("the file is not a GPX file and not a KML file")
	errEmpty  = errors.New("the file has no places")
	errPlaces = fmt.Errorf("the file has more than %d places", maxPlaces)
	errSize   = fmt.Errorf("the file has more than %d MB", maxBytes>>20)
	errToken  = fmt.Errorf("a tag or a text has more than %d MB", maxToken>>20)
	errLevels = fmt.Errorf("an element has more than %d levels", maxLevels)
)

// Place is one place of a route.
type Place struct {
	Latitude, Longitude float64
	After               time.Duration // the time since the first place
}

// kind is a kind of places. A file can have more than one kind, and Parse uses the first
// one that has a place.
type kind int

// The kinds of places.
const (
	line   kind = iota // a track of GPX, or a gx:Track of KML
	path               // a route of GPX, or a LineString of KML
	single             // a waypoint of GPX, or a Point of KML
	kinds              // the number of kinds
)

// list is the places of one kind, with a time for each place that has one.
type list struct {
	places []Place
	times  []time.Time // zero for a place without a time
}

// add adds a place to l. The texts are degrees.
func (l *list) add(latitude, longitude string, at time.Time) error {
	if len(l.places) == maxPlaces {
		return errPlaces
	}
	lat, err := android.ParseLatitude(latitude)
	if err != nil {
		return err
	}
	lon, err := android.ParseLongitude(longitude)
	if err != nil {
		return err
	}
	l.places = append(l.places, Place{Latitude: lat, Longitude: lon})
	l.times = append(l.times, at)
	return nil
}

// addCoordinates adds the places in text, which has the form of KML: longitude, latitude, and
// an optional altitude for each place.
func (l *list) addCoordinates(text string) error {
	for part := range strings.FieldsSeq(text) {
		longitude, rest, ok := strings.Cut(part, ",")
		if !ok {
			return fmt.Errorf("%q is not a place", android.CleanText(part))
		}
		latitude, _, _ := strings.Cut(rest, ",")
		if err := l.add(latitude, longitude, time.Time{}); err != nil {
			return err
		}
	}
	return nil
}

// timed returns the places with their times. When a place has no time, when a time is before an
// earlier one, or when all times are the same, each place comes one step after the last one.
func (l list) timed() []Place {
	usable := l.times[len(l.times)-1].After(l.times[0])
	for i, t := range l.times {
		usable = usable && !t.IsZero() && (i == 0 || !t.Before(l.times[i-1]))
	}
	for i := range l.places {
		l.places[i].After = time.Duration(i) * step
		if usable {
			l.places[i].After = l.times[i].Sub(l.times[0])
		}
	}
	return l.places
}

// Parse returns the places of the route in a GPX file or in a KML file. A track comes before a
// route, and a route comes before single places. All tracks of a file make one route.
func Parse(r io.Reader) ([]Place, error) {
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	places, err := parse(limited)
	if limited.N == 0 {
		return nil, errSize
	}
	return places, err
}

// parse is Parse without the limit for the size.
func parse(r io.Reader) ([]Place, error) {
	in := &io.LimitedReader{R: r}
	plain := xml.NewDecoder(in)
	plain.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return ascii{input}, nil }
	d := xml.NewTokenDecoder(&tokens{d: plain, in: in})
	root, err := first(d)
	if err != nil {
		return nil, err
	}
	var lists [kinds]list
	switch root.Name.Local {
	case "gpx":
		err = parseGPX(d, &lists)
	case "kml":
		err = parseKML(d, &lists)
	default:
		err = errFormat
	}
	if err != nil {
		return nil, err
	}
	for _, l := range lists {
		if len(l.places) > 0 {
			return l.timed(), nil
		}
	}
	return nil, errEmpty
}

// tokens gives the tokens of a file up to the limits for one token and for the levels. The decoder keeps
// each token and each open element, and they need much more memory than their bytes in the file.
type tokens struct {
	d      *xml.Decoder
	in     *io.LimitedReader // the input of d
	levels int
}

// Token implements xml.TokenReader.
func (t *tokens) Token() (xml.Token, error) {
	t.in.N = maxToken
	next, err := t.d.Token()
	if t.in.N == 0 {
		return nil, errToken
	}
	switch next.(type) {
	case xml.StartElement:
		t.levels++
	case xml.EndElement:
		t.levels--
	}
	if t.levels > maxLevels {
		return nil, errLevels
	}
	return next, err
}

// ascii reads a text in another character set than UTF-8. It gives "?" for each byte that is not
// ASCII. Only names have such bytes, because the numbers are ASCII in each usual character set.
type ascii struct{ r io.Reader }

// Read implements io.Reader.
func (a ascii) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	for i, b := range p[:n] {
		if b >= utf8.RuneSelf {
			p[i] = '?'
		}
	}
	return n, err
}

// first returns the first element of a file.
func first(d *xml.Decoder) (xml.StartElement, error) {
	for {
		t, err := d.Token()
		if err != nil {
			return xml.StartElement{}, errFormat
		}
		if e, ok := t.(xml.StartElement); ok {
			return e, nil
		}
	}
}

// elements calls f for each element after the first one until the end of the file. f can read
// the element, and then its parts give no call.
func elements(d *xml.Decoder, f func(e xml.StartElement) error) error {
	for {
		t, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return damaged(err)
		}
		if e, ok := t.(xml.StartElement); ok {
			if err := f(e); err != nil {
				return err
			}
		}
	}
}

// decode reads the element e into v.
func decode(d *xml.Decoder, v any, e xml.StartElement) error {
	if err := d.DecodeElement(v, &e); err != nil {
		return damaged(err)
	}
	return nil
}

// damaged returns the error for a file with the fault err. The text can have parts of the file.
func damaged(err error) error {
	return errors.New("the file is damaged: " + android.CleanText(err.Error()))
}

// parseTime returns the time in s, or zero.
func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(s))
	if err != nil {
		return time.Time{}
	}
	return t
}

// parseGPX adds the places of a GPX file to lists.
func parseGPX(d *xml.Decoder, lists *[kinds]list) error {
	names := map[string]kind{"trkpt": line, "rtept": path, "wpt": single}
	return elements(d, func(e xml.StartElement) error {
		k, ok := names[e.Name.Local]
		if !ok {
			return nil
		}
		var p struct {
			Latitude  string `xml:"lat,attr"`
			Longitude string `xml:"lon,attr"`
			Time      string `xml:"time"`
		}
		if err := decode(d, &p, e); err != nil {
			return err
		}
		return lists[k].add(p.Latitude, p.Longitude, parseTime(p.Time))
	})
}

// parseKML adds the places of a KML file to lists.
func parseKML(d *xml.Decoder, lists *[kinds]list) error {
	names := map[string]kind{"LineString": path, "Point": single}
	return elements(d, func(e xml.StartElement) error {
		if e.Name.Local == "Track" {
			return parseTrack(d, e, &lists[line])
		}
		k, ok := names[e.Name.Local]
		if !ok {
			return nil
		}
		var p struct {
			Coordinates string `xml:"coordinates"`
		}
		if err := decode(d, &p, e); err != nil {
			return err
		}
		return lists[k].addCoordinates(p.Coordinates)
	})
}

// parseTrack adds the places of the gx:Track e to l. The track has the times and the places in
// two lists with the same order.
func parseTrack(d *xml.Decoder, e xml.StartElement, l *list) error {
	var p struct {
		When  []string `xml:"when"`
		Coord []string `xml:"coord"`
	}
	if err := decode(d, &p, e); err != nil {
		return err
	}
	for i, c := range p.Coord {
		v := strings.Fields(c)
		if len(v) == 0 {
			continue // KML permits a place that is not known
		}
		if len(v) < 2 {
			return fmt.Errorf("%q is not a place", android.CleanText(c))
		}
		var at time.Time
		if i < len(p.When) {
			at = parseTime(p.When[i])
		}
		if err := l.add(v[1], v[0], at); err != nil {
			return err
		}
	}
	return nil
}
