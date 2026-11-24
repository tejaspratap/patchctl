// Package osinfo identifies the Linux distribution and its init system.
package osinfo

import (
	"context"
	"strings"

	"github.com/tejaspratap/patchctl/internal/sys"
)

// Family groups distributions that share a package manager.
type Family string

const (
	Debian  Family = "debian" // Debian, Ubuntu and derivatives: apt
	RHEL    Family = "rhel"   // RHEL, CentOS Stream, Alma, Rocky, Oracle, Amazon Linux, Fedora: dnf
	Alpine  Family = "alpine" // apk
	Unknown Family = ""
)

// OS is the parsed /etc/os-release.
type OS struct {
	ID        string   `json:"id"`
	Like      []string `json:"id_like,omitempty"`
	VersionID string   `json:"version_id,omitempty"`
	Codename  string   `json:"codename,omitempty"`
	Pretty    string   `json:"pretty_name,omitempty"`
}

// Read parses /etc/os-release (or /usr/lib/os-release).
func Read(s sys.System) OS {
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, err := s.ReadFile(p); err == nil {
			return Parse(string(b))
		}
	}
	return OS{}
}

// Parse parses os-release content.
func Parse(content string) OS {
	var o OS
	for _, line := range strings.Split(content, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			o.ID = strings.ToLower(v)
		case "ID_LIKE":
			o.Like = strings.Fields(strings.ToLower(v))
		case "VERSION_ID":
			o.VersionID = v
		case "VERSION_CODENAME":
			o.Codename = v
		case "PRETTY_NAME":
			o.Pretty = v
		}
	}
	return o
}

// Family maps the distribution to its package-manager family.
func (o OS) Family() Family {
	for _, id := range append([]string{o.ID}, o.Like...) {
		switch id {
		case "debian", "ubuntu":
			return Debian
		case "rhel", "centos", "fedora", "almalinux", "rocky", "ol", "amzn":
			return RHEL
		case "alpine":
			return Alpine
		}
	}
	return Unknown
}

func (o OS) String() string {
	if o.Pretty != "" {
		return o.Pretty
	}
	if o.ID == "" {
		return "unknown OS"
	}
	return strings.TrimSpace(o.ID + " " + o.VersionID)
}

// Init is the service manager.
type Init string

const (
	Systemd Init = "systemd"
	OpenRC  Init = "openrc"
	NoInit  Init = "none" // containers: services can't be managed, checks are skipped
)

// DetectInit finds the running init system.
func DetectInit(s sys.System) Init {
	if sys.Exists(s, "/run/systemd/system") {
		return Systemd
	}
	if _, err := s.LookPath("rc-service"); err == nil && sys.Exists(s, "/run/openrc") {
		return OpenRC
	}
	return NoInit
}

// ServiceCmd returns the command for a service action (start, stop, restart,
// reload, enable, disable), or nil when there is no init to talk to.
func (i Init) ServiceCmd(action, name string) []string {
	switch i {
	case Systemd:
		return []string{"systemctl", action, name}
	case OpenRC:
		switch action {
		case "enable":
			return []string{"rc-update", "add", name, "default"}
		case "disable":
			return []string{"rc-update", "del", name, "default"}
		}
		return []string{"rc-service", name, action}
	}
	return nil
}

// Active reports whether a service is running. ok is false when the state
// can't be known (no init, unknown service).
func (i Init) Active(ctx context.Context, s sys.System, name string) (active, ok bool) {
	switch i {
	case Systemd:
		out, _ := s.Output(ctx, "systemctl", "is-active", name)
		st := strings.TrimSpace(out)
		return st == "active" || st == "reloading", st != "" && st != "unknown"
	case OpenRC:
		out, err := s.Output(ctx, "rc-service", name, "status")
		if strings.Contains(out, "does not exist") {
			return false, false
		}
		return err == nil && strings.Contains(out, "started"), true
	}
	return false, false
}

// Exists reports whether the init knows a service.
func (i Init) Exists(ctx context.Context, s sys.System, name string) bool {
	switch i {
	case Systemd:
		out, _ := s.Output(ctx, "systemctl", "list-unit-files", "--no-legend", name+".service")
		return strings.Contains(out, name+".service")
	case OpenRC:
		return sys.Exists(s, "/etc/init.d/"+name)
	}
	return false
}
