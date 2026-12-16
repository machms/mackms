package s3

import (
	"net"
	"net/http"
	"time"

	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/protocols/internal/objectstore"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

func Start(w *core.Runtime, l net.Listener) error {
	g, err := gateway(w)
	if err != nil {
		return err
	}
	go g.Serve(l)
	return nil
}

func gateway(w *core.Runtime) (*objectstore.Gateway, error) {
	v := w.Config.Values
	auth := aws.Credentials{AccessKeyID: v["ak"], SecretAccessKey: v["sk"], SessionToken: v["token"]}
	return objectstore.New(w, objectstore.Endpoint(w), "/"+v["bucket"], func(out *http.Request, _ string) error {
		out.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
		return v4.NewSigner().SignHTTP(out.Context(), auth, out, "UNSIGNED-PAYLOAD", "s3", v["region"], time.Now(), func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	})
}
