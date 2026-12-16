package objectstore

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/machms/mackms/internal/core"
)

func TestInvalidBucketMode(t *testing.T) {
	for _, tc := range []struct{ mode, bucket string }{
		{"Original", "test-bucket"},
		{"other", "test-bucket"},
		{"original", ""},
		{"", ""},
		{"alias", ""},
	} {
		w := core.New(core.Profile{Kind: "s3", BucketMode: tc.mode, Values: map[string]string{"bucket": tc.bucket}})
		if _, err := New(w, "objects.example", "", nil); err == nil {
			t.Fatalf("accepted unknown mode or missing original bucket: %q", tc.mode)
		}
	}
}

func TestListRewriteOnlyWhenBucketChanges(t *testing.T) {
	for _, tc := range []struct {
		mode, bucket string
		rewrite      bool
	}{
		{"", "reports", false},
		{"original", "reports", false},
		{"alias", "files", false},
		{"alias", "reports", true},
	} {
		w := core.New(core.Profile{Kind: "s3", BucketMode: tc.mode, Values: map[string]string{"bucket": tc.bucket}})
		g, err := New(w, "objects.example", "/"+tc.bucket, nil)
		if err != nil || g.rewriteList != tc.rewrite {
			t.Errorf("mode=%q bucket=%q want rewrite=%v, err=%v", tc.mode, tc.bucket, tc.rewrite, err)
		}
	}
}

func TestWriteListPreservesXML(t *testing.T) {
	const head = `<?xml version="1.0" encoding="UTF-8"?>
<s:ListBucketResult xmlns:s="http://s3.amazonaws.com/doc/2006-03-01/" xmlns:x="urn:extension">
  <x:Name>extension</x:Name><s:Prefix/>
  <s:Name x:flag="1">`
	const tail = `</s:Name>
  <s:Contents><s:Owner><s:Name>owner</s:Name></s:Owner><s:Key>a&#x26;b</s:Key></s:Contents>
</s:ListBucketResult>`
	page := strings.Repeat(`<s:Contents><s:Key>a&amp;b</s:Key></s:Contents>`, 999)
	largeTail := strings.Replace(tail, "<s:Contents>", page+"<s:Contents>", 1)
	const other = "<Result><Name>unchanged</Name></Result>"
	for _, tc := range []struct{ name, input, want string }{
		{"prefixed", head + `test<!--split--><![CDATA[-bucket]]>` + tail, head + `files<!--split-->` + tail},
		{"other-root", other, other},
		{"large-page", head + "bucket" + largeTail, head + "files" + largeTail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got strings.Builder
			if err := writeList(&got, iotest.HalfReader(strings.NewReader(tc.input))); err != nil {
				t.Fatal(err)
			}
			if got.String() != tc.want {
				t.Fatal("list XML changed outside the bucket name")
			}
		})
	}
}

func TestInvalidList(t *testing.T) {
	for _, body := range []string{"", "  ", "not XML", "<ListBucketResult>", "<A/><B/>",
		"<A>" + strings.Repeat("x", 1<<20+1) + "</A>"} {
		if err := writeList(io.Discard, strings.NewReader(body)); err == nil {
			t.Errorf("accepted malformed or oversized XML (%d bytes)", len(body))
		}
	}
	r, w := io.Pipe()
	r.Close()
	defer w.Close()
	if err := writeList(w, strings.NewReader("<A/>")); err != io.ErrClosedPipe {
		t.Fatal("flush failure lost", err)
	}
}
