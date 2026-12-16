package main

/*
#include <stdlib.h>
int mkms_verify_helper(const char *path, int python, int pid);
*/
import "C"
import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/machms/mackms/internal/locale"
	"github.com/machms/mackms/internal/scriptlab"
)

func verifyHelper(path string, python bool, pid int) bool {
	name := C.CString(path)
	defer C.free(unsafe.Pointer(name))
	var role C.int
	if python {
		role = 1
	}
	return C.mkms_verify_helper(name, role, C.int(pid)) != 0
}

// Separate from the live worker protocol. Never launch an interpreter from
// PATH or forward stdin before checking the identity of the running helper.
func previewInterceptor(ctx context.Context, q scriptlab.Request) (scriptlab.Response, error) {
	var reply scriptlab.Response
	invalid := errors.New(locale.Text("无法验证内置辅助程序，请使用签名版 MacKMS.app 中的 mkms", "Cannot verify helpers. Use mkms inside a signed MacKMS.app."))
	failed := errors.New(locale.Text("无法完成离线测试，请检查应用或缩小测试批次", "Offline evaluation failed. Check the app or use a smaller batch."))
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > scriptlab.MaxRequest {
		return reply, errors.New(locale.Text("模拟输入超过 2 MiB，请缩小批次", "Synthetic input exceeds 2 MiB. Use a smaller batch."))
	}
	exe, err := os.Executable()
	if err != nil {
		return reply, invalid
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil || !filepath.IsAbs(exe) {
		return reply, invalid
	}
	dir := filepath.Dir(exe)
	proxy := filepath.Join(dir, "kms-proxy")
	if !verifyHelper(proxy, false, 0) || (q.Source != "" && !verifyHelper(filepath.Join(dir, "kms-python"), true, 0)) {
		return reply, invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, proxy, "--preview-interceptor")
	cmd.Dir = "/"
	cmd.Env = []string{}
	in, err := cmd.StdinPipe()
	if err != nil {
		return reply, failed
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return reply, failed
	}
	defer out.Close()
	if cmd.Start() != nil {
		return reply, failed
	}
	if !verifyHelper(proxy, false, cmd.Process.Pid) {
		cancel()
		cmd.Wait()
		return reply, invalid
	}
	if _, err = in.Write(raw); err != nil || in.Close() != nil {
		cancel()
		cmd.Wait()
		return reply, failed
	}
	data, err := io.ReadAll(io.LimitReader(out, scriptlab.MaxResponse+1))
	if err != nil || len(data) > scriptlab.MaxResponse {
		cancel()
	}
	if cmd.Wait() != nil || ctx.Err() != nil || json.Unmarshal(data, &reply) != nil {
		return reply, failed
	}
	return reply, nil
}
