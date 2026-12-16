package main

/*
#cgo CFLAGS: -mmacosx-version-min=13.0
#cgo LDFLAGS: -framework Foundation -framework Security -mmacosx-version-min=13.0
#include <stdlib.h>
#include <readpassphrase.h>
#include <string.h>
int kms_prefers_chinese(void);
char *kms_send(const char *);
static void clear_string(char *value) {
    size_t size = strlen(value);
    if (size) memset_s(value, size, 0, size);
    free(value);
}
*/
import "C"
import (
	"encoding/json"
	"errors"
	"fmt"
	"unsafe"

	"github.com/machms/mackms/internal/locale"
)

func systemLanguage() string {
	if C.kms_prefers_chinese() != 0 {
		return locale.Chinese
	}
	return locale.English
}

func call(q request) (reply, error) {
	q.Language = locale.Current()
	var r reply
	data, err := json.Marshal(q)
	if err != nil {
		return r, errors.New(locale.Text("请求无法编码", "Could not encode the request"))
	}
	defer clear(data)
	msg := C.CString(string(data))
	defer C.clear_string(msg)
	out := C.kms_send(msg)
	if out == nil {
		return r, errors.New(locale.Text("无法连接通过验签的 kmsd，请先打开签名版 MacKMS.app 并启用后台服务", "Could not connect to a verified kmsd. Open the signed MacKMS.app and enable the background service"))
	}
	defer C.clear_string(out)
	if err = json.Unmarshal(unsafe.Slice((*byte)(unsafe.Pointer(out)), int(C.strlen(out))), &r); err != nil {
		return r, errors.New(locale.Text("服务响应无效", "Invalid service response"))
	}
	if r.Error != "" {
		return r, errors.New(r.Error)
	}
	return r, nil
}

// Only read secrets from the controlling terminal, never flags, pipes or files.
func readHidden(field string) (string, error) {
	prompt := C.CString(fmt.Sprintf(locale.Text("%s（隐藏输入）> ", "%s (hidden input)> "), field))
	defer C.free(unsafe.Pointer(prompt))
	var data [4098]byte
	defer clear(data[:])
	p := C.readpassphrase(prompt, (*C.char)(unsafe.Pointer(&data[0])), C.size_t(len(data)), C.RPP_REQUIRE_TTY)
	if p == nil || data[4096] != 0 {
		return "", errors.New(locale.Text("需要交互终端且字段不得超过 4096 字节", "Use an interactive terminal and enter at most 4096 bytes per field"))
	}
	return C.GoString(p), nil
}
