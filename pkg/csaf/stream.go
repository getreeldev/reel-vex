package csaf

import (
	"net/url"
	"strings"
)

// StreamOf names the product stream a Red Hat platform CPE stands for, as
// stored in Statement.Stream. Red Hat Enterprise Linux's main stream of a
// major release, whatever its repository (cpe:/o:redhat:enterprise_linux:9::baseos,
// cpe:/a:redhat:enterprise_linux:9::appstream), is "rhel-9": the stream a
// scanner names with distro=rhel-9.x or redhat-9.x (RHELStream). Every other
// Red Hat platform — an extended-support stream (rhel_eus, rhel_aus, rhel_e4s,
// rhel_tus, rhel_els) or a layered product — is StreamOtherRedHat, which no
// scanner distro names: one value rather than the CPE, so a build shipped in
// several such streams stays one row. Another vendor's platform has no stream: only Red Hat
// names one package by the same bare PURL across releases, and recording
// SUSE's streams would multiply its rows for no query that reads them.
func StreamOf(cpe string) string {
	part, ok := strings.CutPrefix(cpe, "cpe:/")
	if !ok {
		return ""
	}
	f := strings.Split(part, ":")
	if len(f) < 3 || f[1] != "redhat" {
		return ""
	}
	if len(f) >= 4 && f[2] == "enterprise_linux" {
		if major := leadingDigits(f[3]); major != "" && (len(f[3]) == len(major) || f[3][len(major)] == '.') {
			return "rhel-" + major
		}
	}
	return StreamOtherRedHat
}

// StreamOtherRedHat is the stream of a Red Hat platform other than a RHEL main
// stream (see StreamOf).
const StreamOtherRedHat = "redhat-other"

// RHELStream is the stream (see StreamOf) a Red Hat rpm PURL's distro names:
// "rhel-9" for distro=rhel-9.4 (Grype, Syft) or distro=redhat-9.4 (Trivy),
// "" for any other PURL.
func RHELStream(purl string) string {
	if !strings.HasPrefix(purl, "pkg:rpm/redhat/") {
		return ""
	}
	q := strings.IndexByte(purl, '?')
	if q < 0 {
		return ""
	}
	qs := purl[q+1:]
	if i := strings.IndexByte(qs, '#'); i >= 0 {
		qs = qs[:i]
	}
	vals, err := url.ParseQuery(qs)
	if err != nil {
		return ""
	}
	d := vals.Get("distro")
	for _, prefix := range []string{"rhel-", "redhat-"} {
		if rest, ok := strings.CutPrefix(d, prefix); ok {
			if major := leadingDigits(rest); major != "" && (len(rest) == len(major) || rest[len(major)] == '.') {
				return "rhel-" + major
			}
		}
	}
	return ""
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}
