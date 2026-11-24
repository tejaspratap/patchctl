package apply

import (
	"sort"
	"strings"
)

// iniSettings reads the active "key = value" lines of a php.ini.
func iniSettings(content string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, ";") || strings.HasPrefix(t, "[") || strings.HasPrefix(t, "#") {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

// skipKeys come from the packages, not from the operator.
var skipKeys = map[string]bool{"extension": true, "zend_extension": true, "extension_dir": true}

// portIni returns target with every setting that src changed relative to
// def (the pristine php.ini of the old line). It returns the keys it set.
func portIni(src, def, target string) (string, []string) {
	s, d := iniSettings(src), iniSettings(def)
	var keys []string
	for k, v := range s {
		if skipKeys[k] {
			continue
		}
		if dv, ok := d[k]; !ok || dv != v {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return target, nil
	}
	lines := strings.Split(target, "\n")
	for _, k := range keys {
		set := k + " = " + s[k]
		done := false
		// 1. an active line for the key
		for i, line := range lines {
			if lk, _, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.TrimSpace(lk) == k && !strings.HasPrefix(strings.TrimSpace(line), ";") {
				lines[i], done = set, true
				break
			}
		}
		// 2. after its commented-out default
		if !done {
			for i, line := range lines {
				t := strings.TrimSpace(line)
				if lk, _, ok := strings.Cut(strings.TrimPrefix(t, ";"), "="); ok && strings.HasPrefix(t, ";") && strings.TrimSpace(lk) == k {
					lines = append(lines[:i+1], append([]string{set}, lines[i+1:]...)...)
					done = true
					break
				}
			}
		}
		// 3. at the end
		if !done {
			if n := len(lines); n > 0 && lines[n-1] == "" {
				lines = append(lines[:n-1], set, "")
			} else {
				lines = append(lines, set)
			}
		}
	}
	return strings.Join(lines, "\n"), keys
}
