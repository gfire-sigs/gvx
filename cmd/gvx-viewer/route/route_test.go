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

package route

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	gpxStart = `<?xml version="1.0" encoding="UTF-8"?><gpx version="1.1" creator="t" xmlns="http://www.topografix.com/GPX/1/1">`
	kmlStart = `<?xml version="1.0" encoding="UTF-8"?><kml xmlns="http://www.opengis.net/kml/2.2" xmlns:gx="http://www.google.com/kml/ext/2.2"><Document>`
	kmlEnd   = `</Document></kml>`
)

// point returns a place of a GPX file.
func point(name string, lat, lon float64, at string) string {
	if at != "" {
		at = "<ele>3</ele><time>" + at + "</time>"
	}
	return fmt.Sprintf(`<%s lat="%g" lon="%g">%s</%s>`, name, lat, lon, at, name)
}

func TestParse(t *testing.T) {
	for _, tt := range []struct {
		name string
		file string
		want []Place
	}{
		{
			"track with times", gpxStart + point("wpt", 9, 9, "") + "<trk><name>a</name><trkseg>" +
				point("trkpt", 1, 2, "2026-01-02T03:04:05Z") + point("trkpt", 1.5, -2, "2026-01-02T03:04:07.5Z") +
				"</trkseg><trkseg>" + point("trkpt", 3, 4, "2026-01-02T04:05:05+01:00") + "</trkseg></trk></gpx>",
			[]Place{{1, 2, 0}, {1.5, -2, 2500 * time.Millisecond}, {3, 4, time.Minute}},
		},
		{
			"track without one time", gpxStart + "<trk><trkseg>" +
				point("trkpt", 1, 2, "2026-01-02T03:04:05Z") + point("trkpt", 3, 4, "") + "</trkseg></trk></gpx>",
			[]Place{{1, 2, 0}, {3, 4, step}},
		},
		{
			"track with times in the wrong order", gpxStart + "<trk><trkseg>" +
				point("trkpt", 1, 2, "2026-01-02T03:04:05Z") + point("trkpt", 3, 4, "2026-01-02T03:04:04Z") + "</trkseg></trk></gpx>",
			[]Place{{1, 2, 0}, {3, 4, step}},
		},
		{
			"track with one time for all places", gpxStart + "<trk><trkseg>" +
				point("trkpt", 1, 2, "2026-01-02T03:04:05Z") + point("trkpt", 3, 4, "2026-01-02T03:04:05Z") + "</trkseg></trk></gpx>",
			[]Place{{1, 2, 0}, {3, 4, step}},
		},
		{
			"another character set", "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><gpx><wpt lat=\"1\" lon=\"2\"><name>Z\xfcrich</name></wpt></gpx>",
			[]Place{{1, 2, 0}},
		},
		{
			"route before waypoints", gpxStart + point("wpt", 9, 9, "") + "<rte>" + point("rtept", 1, 2, "") + point("rtept", 3, 4, "") + "</rte></gpx>",
			[]Place{{1, 2, 0}, {3, 4, step}},
		},
		{"waypoints", gpxStart + point("wpt", 9, 8, "") + "</gpx>", []Place{{9, 8, 0}}},
		{
			"line of KML", kmlStart + "<Placemark><Point><coordinates>7,6,5</coordinates></Point></Placemark><Placemark><LineString><coordinates>\n 2,1,0\n 4,3 </coordinates></LineString></Placemark>" + kmlEnd,
			[]Place{{1, 2, 0}, {3, 4, step}},
		},
		{
			"points of KML", kmlStart + "<Folder><Placemark><Point><coordinates>7,6,5</coordinates></Point></Placemark></Folder>" + kmlEnd,
			[]Place{{6, 7, 0}},
		},
		{
			"track of KML", kmlStart + "<Placemark><gx:Track><when>2026-01-02T03:04:05Z</when><when>2026-01-02T03:04:06Z</when><when>2026-01-02T03:04:09Z</when>" +
				"<gx:coord>2 1 0</gx:coord><gx:coord/><gx:coord>4 3 0</gx:coord></gx:Track></Placemark>" + kmlEnd,
			[]Place{{1, 2, 0}, {3, 4, 4 * time.Second}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := Parse(strings.NewReader(tt.file)); err != nil || !slices.Equal(got, tt.want) {
				t.Errorf("Parse is %v, %v, want %v", got, err, tt.want)
			}
		})
	}
}

func TestParseError(t *testing.T) {
	for _, tt := range []struct{ name, file, want string }{
		{"empty file", "", "the file is not a GPX file and not a KML file"},
		{"other text", "PK\x03\x04", "the file is not a GPX file and not a KML file"},
		{"other XML", "<html></html>", "the file is not a GPX file and not a KML file"},
		{"no places", gpxStart + "</gpx>", "the file has no places"},
		{"cut", gpxStart + "<trk><trkseg>" + point("trkpt", 1, 2, ""), "the file is damaged: "},
		{"cut in a place", gpxStart + `<trk><trkseg><trkpt lat="1" lon="2">`, "the file is damaged: "},
		{"no latitude", gpxStart + `<wpt lon="1"/></gpx>`, "the latitude must be a number from -90 to 90"},
		{"large longitude", gpxStart + point("wpt", 1, 180.5, "") + "</gpx>", "the longitude must be a number from -180 to 180"},
		{"one number", kmlStart + "<LineString><coordinates>12</coordinates></LineString>" + kmlEnd, `"12" is not a place`},
		{"one number in a track", kmlStart + "<gx:Track><gx:coord>12</gx:coord></gx:Track>" + kmlEnd, `"12" is not a place`},
		{"too many places", kmlStart + "<LineString><coordinates>" + strings.Repeat("1,1 ", maxPlaces+1) + "</coordinates></LineString>" + kmlEnd, "the file has more than 200000 places"},
		{"too many levels", gpxStart + strings.Repeat("<a>", 100) + strings.Repeat("</a>", 100) + point("wpt", 1, 1, "") + "</gpx>", "the file is damaged: an element has more than 100 levels"},
		{"a large tag", gpxStart + "<a b='" + strings.Repeat(" ", 9<<20) + "'/>" + point("wpt", 1, 1, "") + "</gpx>", "the file is damaged: a tag or a text has more than 8 MB"},
		{"too many bytes", gpxStart + strings.Repeat("<a>"+strings.Repeat(" ", maxBytes/32)+"</a>", 32) + point("wpt", 1, 1, "") + "</gpx>", "the file has more than 32 MB"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := Parse(strings.NewReader(tt.file)); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
				t.Errorf("Parse is %v, %v, want the error %q", got, err, tt.want)
			}
		})
	}
}
