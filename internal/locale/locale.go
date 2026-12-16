// Package locale selects the language for one CLI or worker process.
package locale

import (
	"os"
	"strings"
)

const (
	Chinese = "zh-Hans"
	English = "en"
)

// Workers receive only this setting from the host, never the caller's environment.
var current = workerLanguage(os.Getenv("MACKMS_LANGUAGE"))

func workerLanguage(value string) string {
	if value == English {
		return English
	}
	return Chinese
}

// ConfigureCLI is called once at startup, before parsing commands. Keep the
// caller's locale and the environment of any command launched by mkms intact.
func ConfigureCLI(system func() string) {
	current = preferred(os.Getenv, system)
}

func preferred(getenv func(string) string, system func() string) string {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		value := strings.TrimSpace(getenv(key))
		if value == "" {
			continue
		}
		if i := strings.IndexAny(value, ".@_-"); i >= 0 {
			value = value[:i]
		}
		switch strings.ToLower(value) {
		case "zh":
			return Chinese
		case "en", "c", "posix":
			return English
		default:
			return system()
		}
	}
	return system()
}

func Current() string { return current }

func Text(zh, en string) string {
	if current == English {
		return en
	}
	return zh
}
