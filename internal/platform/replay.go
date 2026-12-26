package platform

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// CheckReplayNames is the safety check that keeps history out of live data. In
// replay mode every topic, consumer group and database a service uses must be a
// replay one ("replay" in its name). For connection URLs, the database name
// (the URL path) is checked.
func CheckReplayNames(names map[string]string) error {
	settings := make([]string, 0, len(names))
	for s := range names {
		settings = append(settings, s)
	}
	sort.Strings(settings)
	var errs []error
	for _, setting := range settings {
		if err := RequireReplayName(setting, names[setting]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// RequireReplayName checks one name or connection URL.
func RequireReplayName(setting, value string) error {
	name := value
	if u, err := url.Parse(value); err == nil && u.Scheme != "" && u.Host != "" {
		name = strings.TrimPrefix(u.Path, "/") // never report the URL: it may hold a password
		value = u.Scheme + "://…/" + name
	}
	if !strings.Contains(strings.ToLower(name), "replay") {
		return fmt.Errorf("replay mode: %s %q is not a replay name; replays must never use live topics, groups or databases", setting, value)
	}
	return nil
}
