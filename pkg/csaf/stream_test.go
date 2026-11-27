package csaf

import "testing"

func TestStreamOf(t *testing.T) {
	for cpe, want := range map[string]string{
		"cpe:/o:redhat:enterprise_linux:9::baseos":    "rhel-9",
		"cpe:/a:redhat:enterprise_linux:9::appstream": "rhel-9",
		"cpe:/o:redhat:enterprise_linux:10":           "rhel-10",
		"cpe:/o:redhat:enterprise_linux:6":            "rhel-6",
		"cpe:/o:redhat:enterprise_linux:8.6::baseos":  "rhel-8",
		"cpe:/o:redhat:rhel_eus:9.4::baseos":          StreamOtherRedHat,
		"cpe:/o:redhat:rhel_els:7":                    StreamOtherRedHat,
		"cpe:/a:redhat:openshift:4":                   StreamOtherRedHat,
		"cpe:/o:redhat:enterprise_linux":              StreamOtherRedHat,
		"cpe:/o:redhat:enterprise_linux:9x":           StreamOtherRedHat,
		"cpe:/o:suse:sles:15:sp6":                     "",
		"cpe:/o:opensuse:tumbleweed":                  "",
		"pkg:rpm/redhat/bzip2":                        "",
		"":                                            "",
	} {
		if got := StreamOf(cpe); got != want {
			t.Errorf("StreamOf(%q) = %q, want %q", cpe, got, want)
		}
	}
}

func TestRHELStream(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:rpm/redhat/bzip2-libs@1.0.8-8.el9?arch=x86_64&distro=rhel-9.3":   "rhel-9",
		"pkg:rpm/redhat/bzip2-libs@1.0.8-8.el9?arch=x86_64&distro=redhat-9.3": "rhel-9",
		"pkg:rpm/redhat/libXi?distro=redhat-10.0":                             "rhel-10",
		"pkg:rpm/redhat/libXi?distro=rhel-10":                                 "rhel-10",
		"pkg:rpm/redhat/crun?distro=hummingbird-20251124":                     "",
		"pkg:rpm/redhat/crun?distro=rhel-x":                                   "",
		"pkg:rpm/redhat/crun?distro=rhel-10x":                                 "",
		"pkg:rpm/redhat/crun@1.0":                                             "",
		"pkg:rpm/suse/chromium?distro=sles-15.6":                              "",
		"pkg:rpm/almalinux/bash?distro=rhel-9.3":                              "",
		"cpe:/o:redhat:enterprise_linux:9":                                    "",
	} {
		if got := RHELStream(purl); got != want {
			t.Errorf("RHELStream(%q) = %q, want %q", purl, got, want)
		}
	}
}

// A relationship's component PURLs carry the stream of the platform it is
// composed into; the platform's CPE and an uncomposed product carry none.
func TestExtractStreams(t *testing.T) {
	doc := []byte(`{
	  "document": {"category": "csaf_vex", "csaf_version": "2.0", "title": "t", "publisher": {"category": "vendor", "name": "Red Hat", "namespace": "https://www.redhat.com"},
	    "tracking": {"id": "CVE-2025-1", "status": "final", "version": "1", "initial_release_date": "2025-01-01T00:00:00Z", "current_release_date": "2025-01-01T00:00:00Z", "revision_history": [{"date": "2025-01-01T00:00:00Z", "number": "1", "summary": "s"}]}},
	  "product_tree": {
	    "branches": [{"category": "vendor", "name": "Red Hat", "branches": [
	      {"category": "product_name", "name": "rhel9", "product": {"name": "RHEL 9", "product_id": "rhel9", "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:9::baseos"}}},
	      {"category": "product_name", "name": "rhel10", "product": {"name": "RHEL 10", "product_id": "rhel10", "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:10"}}},
	      {"category": "product_version", "name": "bz", "product": {"name": "bzip2", "product_id": "bzip2", "product_identification_helper": {"purl": "pkg:rpm/redhat/bzip2"}}},
	      {"category": "product_version", "name": "bzf", "product": {"name": "bzip2 fixed", "product_id": "bzip2-fixed", "product_identification_helper": {"purl": "pkg:rpm/redhat/bzip2@1.0.8-10.el9_5?arch=src"}}}
	    ]}],
	    "relationships": [
	      {"category": "default_component_of", "product_reference": "bzip2", "relates_to_product_reference": "rhel10", "full_product_name": {"name": "x", "product_id": "rhel10:bzip2"}},
	      {"category": "default_component_of", "product_reference": "bzip2-fixed", "relates_to_product_reference": "rhel9", "full_product_name": {"name": "y", "product_id": "rhel9:bzip2-fixed"}}
	    ]},
	  "vulnerabilities": [{"cve": "CVE-2025-1", "product_status": {"known_not_affected": ["rhel10:bzip2"], "fixed": ["rhel9:bzip2-fixed"], "known_affected": ["bzip2"]}}]
	}`)
	stmts, err := Extract(doc)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range stmts {
		got[s.Status+" "+s.ProductID] = s.Stream
	}
	want := map[string]string{
		"not_affected pkg:rpm/redhat/bzip2":                  "rhel-10",
		"not_affected cpe:/o:redhat:enterprise_linux:10":     "",
		"fixed pkg:rpm/redhat/bzip2@1.0.8-10.el9_5?arch=src": "rhel-9",
		"fixed cpe:/o:redhat:enterprise_linux:9::baseos":     "",
		"affected pkg:rpm/redhat/bzip2":                      "",
	}
	if len(got) != len(want) {
		t.Fatalf("statements = %v, want %v", got, want)
	}
	for k, w := range want {
		if g, ok := got[k]; !ok || g != w {
			t.Errorf("%s: stream %q (present %v), want %q", k, g, ok, w)
		}
	}
	// The permissive extractor records the same streams.
	perm, err := extractPermissive(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range perm {
		if w := want[s.Status+" "+s.ProductID]; s.Stream != w {
			t.Errorf("permissive %s %s: stream %q, want %q", s.Status, s.ProductID, s.Stream, w)
		}
	}
}
