package locale

import "testing"

func TestPreferredLanguage(t *testing.T) {
	for _, tc := range []struct{ all, messages, lang, system, want string }{
		{"zh_CN.UTF-8", "en_US.UTF-8", "en", English, Chinese},
		{"", "EN-gb", "zh_CN", Chinese, English},
		{"", "", "zh-Hans", English, Chinese},
		{"", "", "zh_CN@custom", English, Chinese},
		{"", "", "C.UTF-8", Chinese, English},
		{"POSIX", "", "", Chinese, English},
		{"", "", "", Chinese, Chinese},
		{"", "", "", English, English},
		{"", "de_DE", "en", Chinese, Chinese},
	} {
		env := map[string]string{"LC_ALL": tc.all, "LC_MESSAGES": tc.messages, "LANG": tc.lang}
		got := preferred(func(k string) string { return env[k] }, func() string { return tc.system })
		if got != tc.want {
			t.Errorf("language for %v with system %q was %q, want %q", env, tc.system, got, tc.want)
		}
	}
}
